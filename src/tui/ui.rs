//! Dashboard rendering.
//!
//! Presentation only: every value comes from [`App`]. No filesystem access and
//! no scanning happens here, which keeps the event loop responsive because
//! scans run on their own worker threads.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::report::format_bytes;

use super::app::{App, ScanStatus, View};
use super::cleanup_summary::{CleanupGroup, GroupSummary, group_for_name};

/// Dark navy background, restrained accents.
mod theme {
    use ratatui::style::Color;

    pub const BACKGROUND: Color = Color::Rgb(17, 15, 21);
    pub const PANEL: Color = Color::Rgb(25, 22, 31);
    pub const BORDER: Color = Color::Rgb(62, 48, 78);
    pub const TEXT: Color = Color::Rgb(224, 216, 236);
    pub const MUTED: Color = Color::Rgb(150, 140, 168);
    pub const GREEN: Color = Color::Rgb(130, 200, 160);
    pub const AMBER: Color = Color::Rgb(230, 180, 100);
    pub const RED: Color = Color::Rgb(230, 120, 130);
    pub const ACCENT: Color = Color::Rgb(190, 120, 255);
    pub const BLUE: Color = Color::Rgb(120, 150, 190);
}

fn base_style() -> Style {
    Style::default().bg(theme::BACKGROUND).fg(theme::TEXT)
}

fn block(title: &'static str) -> Block<'static> {
    Block::default()
        .title(Line::from(Span::styled(
            format!(" {title} "),
            Style::default().fg(theme::ACCENT),
        )))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::BORDER))
        .style(Style::default().bg(theme::PANEL))
}

/// Render one frame.
pub fn render(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(base_style()), area);

    if app.help_visible() {
        if app.advanced() {
            render_help(frame, app, area);
        } else {
            render_guided_help(frame, app, area);
        }
        return;
    }

    if app.welcome() {
        let root = app
            .default_request()
            .ok()
            .map(|request| request.root.as_path());
        crate::tui::welcome::render(frame, root, app.volumes(), area);
        return;
    }

    match app.view() {
        View::Overview => {
            if app.advanced() {
                render_advanced_overview(frame, app, area);
            } else {
                render_home(frame, app, area);
            }
        }
        View::Results => render_results(frame, app, area),
        View::Discovery => render_review(frame, app, area),
        View::Quarantine => render_quarantine(frame, app, area),
        View::Sqlite => render_sqlite(frame, app, area),
        View::Summary => render_cleanup_summary(frame, app, area),
        View::Outcome => render_cleanup_result(frame, app, area),
        View::Holding => render_holding(frame, app, area),
    }
}

fn current_disk(app: &App) -> Option<super::welcome::DiskUsage> {
    let root = app
        .discovery()
        .report()
        .map(|report| report.root.as_path())
        .or_else(|| {
            app.default_request()
                .ok()
                .map(|request| request.root.as_path())
        });
    super::welcome::disk_usage(root, app.volumes())
}

fn home_logo(width: u16) -> Vec<Line<'static>> {
    if let Some(lines) = super::welcome::shadow_logo_lines(width) {
        return lines;
    }
    let kind = if width >= 60 {
        super::welcome::LogoKind::Compact
    } else {
        super::welcome::LogoKind::Text
    };
    super::welcome::logo_lines(kind, super::welcome::ascii_rendering())
}

fn estimate_text(bytes: u64) -> String {
    super::guided::format_size(bytes)
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    let mut text: String = value.chars().take(max.saturating_sub(1)).collect();
    text.push('…');
    text
}

fn group_status(group: &GroupSummary) -> (String, ratatui::style::Color) {
    let status = group.status_label();
    let color = if group.review_items > 0 || group.protected_items > 0 {
        theme::AMBER
    } else {
        theme::GREEN
    };
    (status, color)
}

fn group_line_wide(group: &GroupSummary, width: u16, safe_total: u64) -> Line<'static> {
    let size = if group.safe_bytes > 0 {
        super::guided::format_size(group.safe_bytes)
    } else {
        "—".to_owned()
    };
    let (status, color) = group_status(group);
    let status = truncate_chars(&status, 30);
    let used = 10 + 16 + 9 + 2 + 30 + 1;
    let explanation = truncate_chars(
        group.group.explanation(),
        usize::from(width).saturating_sub(used),
    );
    let glyphs = super::guided::BarGlyphs::current();
    Line::from(vec![
        mini_bar(group.safe_bytes, safe_total, glyphs.safe, theme::GREEN),
        Span::raw(" "),
        Span::styled(
            format!("{:<16}", group.group.name()),
            Style::default().fg(theme::TEXT),
        ),
        Span::styled(format!("{size:>9}  "), Style::default().fg(theme::TEXT)),
        Span::styled(format!("{status:<30} "), Style::default().fg(color)),
        Span::styled(explanation, Style::default().fg(theme::MUTED)),
    ])
}

fn group_line_compact(group: &GroupSummary, width: u16, safe_total: u64) -> Line<'static> {
    let size = if group.safe_bytes > 0 {
        super::guided::format_size(group.safe_bytes)
    } else {
        "—".to_owned()
    };
    let (status, color) = group_status(group);
    let max_status = width.saturating_sub(if width >= 64 { 35 } else { 25 });
    let status = truncate_chars(&status, usize::from(max_status.max(4)));
    let mut spans = Vec::new();
    if width >= 64 {
        let glyphs = super::guided::BarGlyphs::current();
        spans.push(mini_bar(
            group.safe_bytes,
            safe_total,
            glyphs.safe,
            theme::GREEN,
        ));
        spans.push(Span::raw(" "));
    }
    spans.push(Span::styled(
        format!("{:<14}", group.group.name()),
        Style::default().fg(theme::TEXT),
    ));
    spans.push(Span::styled(
        format!("{size:>9}  "),
        Style::default().fg(theme::TEXT),
    ));
    spans.push(Span::styled(status, Style::default().fg(color)));
    Line::from(spans)
}

fn group_rows(groups: &[GroupSummary], width: u16, budget: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if groups.is_empty() || budget == 0 {
        return lines;
    }
    let budget = usize::from(budget);
    let safe_total = groups
        .iter()
        .fold(0_u64, |total, group| total.saturating_add(group.safe_bytes));
    let per_group = if (64..90).contains(&width) { 2 } else { 1 };
    let available = budget.saturating_sub(1).max(1) / per_group;
    let show = groups.len().min(available.max(1));
    for group in groups.iter().take(show) {
        if width >= 90 {
            lines.push(group_line_wide(group, width, safe_total));
        } else if width >= 64 {
            lines.push(group_line_compact(group, width, safe_total));
            lines.push(Line::from(Span::styled(
                format!(
                    "  {}",
                    truncate_chars(
                        group.group.explanation(),
                        usize::from(width).saturating_sub(3)
                    )
                ),
                Style::default().fg(theme::MUTED),
            )));
        } else {
            lines.push(group_line_compact(group, width, safe_total));
        }
        if lines.len() >= budget {
            break;
        }
    }
    if groups.len() > show && lines.len() < budget {
        lines.push(Line::from(Span::styled(
            format!(
                "… {} more categories — press d for details",
                groups.len() - show
            ),
            Style::default().fg(theme::MUTED),
        )));
    }
    lines
}

fn render_body(frame: &mut Frame<'_>, lines: Vec<Line<'static>>, area: Rect) {
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn action_footer(frame: &mut Frame<'_>, area: Rect, action: &str, hint: &str) {
    let hint = if super::guided::ascii_glyphs() {
        hint.replace('·', "|")
    } else {
        hint.to_owned()
    };
    let lines = vec![
        Line::from(Span::styled(
            action.to_owned(),
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(hint, Style::default().fg(theme::MUTED))),
    ];
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), area);
}

#[allow(clippy::too_many_lines)] // one responsive home layout
fn guided_bar(
    total: u64,
    segments: &[super::bars::Segment],
    width: u16,
    empty: char,
) -> (Line<'static>, bool) {
    let (cells, tiny) = super::bars::layout(width, total, segments, empty);
    let mut spans = vec![Span::raw("[")];
    for cell in cells {
        spans.push(Span::styled(
            cell.glyph.to_string(),
            cell.color
                .map_or_else(Style::default, |color| Style::default().fg(color)),
        ));
    }
    spans.push(Span::raw("]"));
    (Line::from(spans), tiny)
}

fn disk_visual_lines(
    summary: &super::cleanup_summary::CleanupSummary,
    usage: super::welcome::DiskUsage,
    width: u16,
    show_legend: bool,
) -> Vec<Line<'static>> {
    let glyphs = super::guided::BarGlyphs::current();
    let safe = summary.safe_bytes.min(usage.used_bytes);
    let decision = summary
        .review_bytes
        .min(usage.used_bytes.saturating_sub(safe));
    let kept = summary
        .protected_bytes
        .min(usage.used_bytes.saturating_sub(safe + decision));
    let untouched = usage.used_bytes.saturating_sub(safe + decision + kept);
    let free = usage.total_bytes.saturating_sub(usage.used_bytes);
    let segments = [
        super::bars::Segment {
            bytes: safe,
            glyph: glyphs.safe,
            color: Some(theme::GREEN),
        },
        super::bars::Segment {
            bytes: decision,
            glyph: glyphs.decision,
            color: Some(theme::AMBER),
        },
        super::bars::Segment {
            bytes: kept,
            glyph: glyphs.kept,
            color: Some(theme::BLUE),
        },
        super::bars::Segment {
            bytes: untouched,
            glyph: glyphs.untouched,
            color: Some(theme::MUTED),
        },
    ];
    let (bar, tiny) = guided_bar(usage.total_bytes, &segments, width, glyphs.free);
    let mut lines = vec![bar];
    if tiny && show_legend {
        lines.push(Line::from(Span::styled(
            "Some segments are too small to show; exact sizes are listed below.",
            Style::default().fg(theme::MUTED),
        )));
    }
    if show_legend {
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "{} safe to clean {}",
                    glyphs.safe,
                    super::guided::format_size(safe)
                ),
                Style::default().fg(theme::GREEN),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "{} needs decision {}",
                    glyphs.decision,
                    super::guided::format_size(decision)
                ),
                Style::default().fg(theme::AMBER),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "{} kept safe {}",
                    glyphs.kept,
                    super::guided::format_size(kept)
                ),
                Style::default().fg(theme::BLUE),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "{} not touched {}",
                    glyphs.untouched,
                    super::guided::format_size(untouched)
                ),
                Style::default().fg(theme::MUTED),
            ),
            Span::raw("   "),
            Span::styled(
                format!("free {}", super::guided::format_size(free)),
                Style::default().fg(theme::MUTED),
            ),
        ]));
    }
    lines
}

fn mini_bar(value: u64, total: u64, glyph: char, color: ratatui::style::Color) -> Span<'static> {
    let filled = super::bars::filled(8, value, total);
    let mut text = String::from("[");
    for index in 0..8 {
        text.push(if index < filled { glyph } else { ' ' });
    }
    text.push(']');
    Span::styled(text, Style::default().fg(color))
}

#[allow(clippy::too_many_lines)] // one responsive home layout
fn render_home(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let logo = home_logo(area.width);
    let logo_height = u16::try_from(logo.len()).unwrap_or(u16::MAX);
    let chunks = Layout::vertical([
        Constraint::Length(logo_height),
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    frame.render_widget(Paragraph::new(logo).alignment(Alignment::Center), chunks[0]);
    frame.render_widget(
        Paragraph::new(super::welcome::disk_lines(current_disk(app), area.width))
            .alignment(Alignment::Center),
        chunks[1],
    );

    let mut body: Vec<Line<'static>> = Vec::new();
    let report = app.discovery().report();
    let summary = app.cleanup_summary();
    if let Some(report) = report {
        if let Some(summary) = &summary {
            body.push(Line::from(Span::styled(
                "ESTIMATED SAFE CLEANUP",
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(Span::styled(
                estimate_text(summary.safe_bytes),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            )));
            if summary.safe_items == 0 {
                body.push(Line::from(Span::styled(
                    "Nothing safe to clean right now.",
                    Style::default().fg(theme::AMBER),
                )));
            } else if summary.review_items > 0 || summary.protected_items > 0 {
                body.push(Line::from(Span::styled(
                    format!(
                        "{} safe item(s) · {} · {} kept-safe item(s) not included.",
                        super::guided::format_count(summary.safe_items),
                        super::guided::decision_phrase(summary.review_items),
                        super::guided::format_count(summary.protected_items)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
                if area.width >= 60 {
                    body.push(Line::from(Span::styled(
                        "Needs your decision means CleanForge leaves it alone; kept safe is never touched.",
                        Style::default().fg(theme::MUTED),
                    )));
                }
            }
            if let Some(usage) = current_disk(app) {
                if area.height >= 22 {
                    body.push(Line::from(""));
                }
                body.extend(disk_visual_lines(
                    summary,
                    usage,
                    area.width.saturating_sub(4).clamp(8, 48),
                    area.width >= 60,
                ));
            }
            let budget = chunks[2].height.saturating_sub(
                u16::try_from(body.len())
                    .unwrap_or(u16::MAX)
                    .saturating_add(1),
            );
            body.push(Line::from(""));
            body.extend(group_rows(&summary.groups, area.width, budget));
            let _ = report;
        }
    } else if app.discovery().status().is_running() || app.status().is_running() {
        let snapshot = if app.discovery().status().is_running() {
            app.discovery().progress().snapshot()
        } else {
            app.progress().snapshot()
        };
        body.push(Line::from(Span::styled(
            "CHECKING YOUR DISK",
            Style::default().fg(theme::MUTED),
        )));
        let width = area.width.saturating_sub(4).clamp(8, 40);
        let filled = usize::try_from(snapshot.files / 2)
            .unwrap_or(usize::MAX)
            .min(usize::from(width));
        let glyphs = super::guided::BarGlyphs::current();
        let mut bar = String::from("[");
        for index in 0..width {
            bar.push(if usize::from(index) < filled {
                glyphs.safe
            } else {
                glyphs.empty
            });
        }
        bar.push(']');
        body.push(Line::from(Span::styled(
            bar,
            Style::default().fg(theme::GREEN),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "{} files inspected…",
                super::guided::format_count(usize::try_from(snapshot.files).unwrap_or(usize::MAX))
            ),
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(Span::styled(
            "This only looks. Nothing is moved or deleted.",
            Style::default().fg(theme::MUTED),
        )));
    } else if let ScanStatus::Failed { message } = app.discovery().status() {
        body.push(Line::from(Span::styled(
            "CHECK COULD NOT FINISH",
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            super::guided::CHECK_FAILED,
            Style::default().fg(theme::TEXT),
        )));
        let _ = message;
    } else if let ScanStatus::Failed { message } = app.status() {
        body.push(Line::from(Span::styled(
            "CHECK COULD NOT FINISH",
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            super::guided::CHECK_FAILED,
            Style::default().fg(theme::TEXT),
        )));
        let _ = message;
    } else {
        body.push(Line::from(Span::styled(
            "READY TO CHECK",
            Style::default().fg(theme::MUTED),
        )));
        body.push(Line::from(Span::styled(
            "Find temporary files and caches you can safely clean.",
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            "Nothing changes until you review and approve.",
            Style::default().fg(theme::MUTED),
        )));
    }

    let (held_count, held_bytes) = app.held_summary();
    if held_count > 0 {
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            format!(
                "{} item(s) in the holding area ({}).",
                super::guided::format_count(held_count),
                super::guided::format_size(held_bytes)
            ),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            "Press r to put items back. Nothing is deleted.",
            Style::default().fg(theme::MUTED),
        )));
    }

    render_body(frame, body, chunks[2]);

    let (action, hint) = if app.discovery().status().is_running() || app.status().is_running() {
        ("Checking…", "This only checks · ? help · q quit")
    } else if summary
        .as_ref()
        .is_some_and(super::cleanup_summary::CleanupSummary::has_safe_items)
    {
        (
            "[ ENTER ] Review safe cleanup",
            "d details   ·   ? help   ·   q quit",
        )
    } else if summary.is_some() {
        (
            "[ ENTER ] Review what was found",
            "d details   ·   ? help   ·   q quit",
        )
    } else {
        (
            "[ ENTER ] Check my disk",
            "d details   ·   ? help   ·   q quit",
        )
    };
    action_footer(frame, chunks[3], action, hint);
}

fn plan_scope(app: &App) -> Option<(usize, u64, Option<u64>, Vec<&'static str>)> {
    let plan = app.plan().plan()?;
    let count = plan.candidates.len();
    let primary = crate::core::scan::primary_bytes(
        plan.estimated_apparent_bytes,
        plan.estimated_allocated_bytes,
    );
    let mut names: Vec<&'static str> = plan
        .candidates
        .iter()
        .filter_map(|candidate| group_for_name(&candidate.category))
        .map(CleanupGroup::name)
        .collect();
    names.sort_unstable();
    names.dedup();
    Some((count, primary, plan.estimated_allocated_bytes, names))
}

fn where_space_lines(
    report: &crate::discovery::DiscoveryReport,
    width: u16,
    max: usize,
) -> Vec<Line<'static>> {
    let mut candidates: Vec<&crate::core::candidate::Candidate> = report
        .candidates
        .iter()
        .filter(|candidate| candidate.primary_size() > 0)
        .collect();
    candidates.sort_by(|left, right| {
        right
            .primary_size()
            .cmp(&left.primary_size())
            .then_with(|| left.path().cmp(right.path()))
    });
    let mut kept_paths: Vec<std::path::PathBuf> = Vec::new();
    let mut rows: Vec<(String, u64, &'static str)> = Vec::new();
    for candidate in candidates {
        if kept_paths
            .iter()
            .any(|path| candidate.path() != path && candidate.path().starts_with(path))
        {
            continue;
        }
        kept_paths.push(candidate.path().to_path_buf());
        let name = super::guided::friendly_location(candidate.path()).to_owned();
        let label = match candidate.eligibility {
            crate::core::candidate::CleanupEligibility::PlanningEligible => "safe to clean",
            crate::core::candidate::CleanupEligibility::ReviewRequired
                if candidate.informational =>
            {
                "not touched — not offered"
            }
            crate::core::candidate::CleanupEligibility::ReviewRequired => {
                "needs your decision — not touched"
            }
            crate::core::candidate::CleanupEligibility::Protected => "kept safe — not touched",
        };
        if let Some((_, bytes, _)) = rows
            .iter_mut()
            .find(|(existing, _, existing_label)| *existing == name && *existing_label == label)
        {
            *bytes = bytes.saturating_add(candidate.primary_size());
        } else {
            rows.push((name, candidate.primary_size(), label));
        }
        if rows.len() >= max {
            break;
        }
    }
    rows.into_iter()
        .map(|(name, bytes, label)| {
            let text = if width < 60 {
                format!("{name}  {}  {label}", super::guided::format_size(bytes))
            } else {
                format!(
                    "{:<20}{:>10}  {label}",
                    name,
                    super::guided::format_size(bytes)
                )
            };
            Line::from(Span::styled(text, Style::default().fg(theme::MUTED)))
        })
        .collect()
}

fn summary_columns(width: u16) -> (usize, usize, usize, usize, bool) {
    let width = usize::from(width);
    if width < 60 {
        return (width.saturating_sub(10), 0, 9, 0, false);
    }
    let show_share = width >= 80;
    let category = 16;
    let disk = 9;
    let share = if show_share { 22 } else { 0 };
    let gaps = if show_share { 3 } else { 2 };
    let available = width.saturating_sub(category + disk + share + gaps);
    let status = if show_share {
        available.clamp(8, 40)
    } else {
        available.max(8)
    };
    (category, status, disk, share, show_share)
}

fn summary_share_bar(
    value: u64,
    total: u64,
    width: usize,
    glyphs: super::guided::BarGlyphs,
) -> Vec<Span<'static>> {
    let cells = width.saturating_sub(2);
    let mut filled = usize::from(super::bars::filled(
        u16::try_from(cells).unwrap_or(u16::MAX),
        value,
        total,
    ));
    if value > 0 && filled == 0 {
        filled = 1;
    }
    let mut spans = vec![Span::raw("[")];
    if filled > 0 {
        spans.push(Span::styled(
            std::iter::repeat_n(glyphs.safe, filled).collect::<String>(),
            Style::default().fg(theme::GREEN),
        ));
    }
    if cells > filled {
        spans.push(Span::raw(" ".repeat(cells - filled)));
    }
    spans.push(Span::raw("]"));
    spans
}

#[allow(clippy::too_many_lines)] // one fixed-width summary table
fn summary_table_lines(
    summary: &super::cleanup_summary::CleanupSummary,
    usage: Option<super::welcome::DiskUsage>,
    width: u16,
    height: u16,
    terminal_height: u16,
    glyphs: super::guided::BarGlyphs,
) -> (usize, Vec<Line<'static>>) {
    let (category_w, status_w, disk_w, share_w, show_share) = summary_columns(width);
    let table_w = category_w + status_w + disk_w + share_w + if show_share { 3 } else { 2 };
    let mut lines = Vec::new();
    let ascii = glyphs.safe.is_ascii();
    let separator = if ascii { " | " } else { " · " };
    let zero = if ascii { "-" } else { "—" };
    if width >= 60 {
        lines.push(Line::from(vec![
            Span::styled("SAFE CLEANUP  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                super::guided::format_size(summary.safe_bytes),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }
    let totals = if width >= 60 {
        format!(
            "{} safe{separator}{}{separator}{} kept safe",
            super::guided::format_count(summary.safe_items),
            super::guided::decision_phrase(summary.review_items),
            super::guided::format_count(summary.protected_items)
        )
    } else {
        format!(
            "{} safe{separator}{}{separator}{} kept",
            super::guided::format_count(summary.safe_items),
            super::guided::decision_compact(summary.review_items),
            super::guided::format_count(summary.protected_items)
        )
    };
    lines.push(Line::from(Span::styled(
        totals,
        Style::default().fg(theme::MUTED),
    )));

    if width >= 60 {
        let header = if show_share {
            format!(
                "{:<category_w$} {:<status_w$} {:>disk_w$} {:>share_w$}",
                "CATEGORY", "STATUS", "ON DISK", "SHARE OF SAFE CLEANUP"
            )
        } else {
            format!(
                "{:<category_w$} {:<status_w$} {:>disk_w$}",
                "CATEGORY", "STATUS", "ON DISK"
            )
        };
        lines.push(Line::from(Span::styled(
            header,
            Style::default()
                .fg(theme::MUTED)
                .add_modifier(Modifier::BOLD),
        )));
        let rule = if ascii {
            "-".repeat(table_w)
        } else {
            "─".repeat(table_w)
        };
        lines.push(Line::from(Span::styled(
            rule,
            Style::default().fg(theme::BORDER),
        )));
    }

    let legend_rows = if width >= 60 { 5 } else { 0 };
    let fixed = if width >= 60 { 2 + 2 + legend_rows } else { 1 };
    let available = usize::from(height).saturating_sub(fixed);
    let descriptions_fit = fixed + summary.groups.len().saturating_mul(2) <= usize::from(height);
    let show_description = width >= 60 && terminal_height >= 24 && height >= 24 && descriptions_fit;
    if width < 60 {
        let max_rows = available.max(1);
        for (index, group) in summary.groups.iter().take(max_rows).enumerate() {
            let size = if group.safe_bytes > 0 {
                super::guided::format_size(group.safe_bytes)
            } else {
                zero.to_owned()
            };
            let name_w = usize::from(width).saturating_sub(9);
            lines.push(Line::from(format!(
                "{:<name_w$}{size:>9}",
                truncate_chars(group.group.name(), name_w)
            )));
            if index + 1 >= max_rows {
                break;
            }
        }
        return (usize::from(width), lines);
    }

    let per_group = if show_description { 2 } else { 1 };
    let mut max_groups = if available >= per_group {
        available / per_group
    } else {
        0
    };
    if summary.groups.len() > max_groups && max_groups > 0 {
        max_groups = max_groups.saturating_sub(1);
    }
    let shown = summary.groups.len().min(max_groups);
    for group in summary.groups.iter().take(shown) {
        let (_, color) = group_status(group);
        let status = group.status_text(status_w, ascii);
        let size = if group.safe_bytes > 0 {
            super::guided::format_size(group.safe_bytes)
        } else {
            zero.to_owned()
        };
        let mut spans = vec![
            Span::styled(
                format!("{:<category_w$}", group.group.name()),
                Style::default().fg(theme::TEXT),
            ),
            Span::raw(" "),
            Span::styled(format!("{status:<status_w$}"), Style::default().fg(color)),
            Span::raw(" "),
            Span::styled(
                format!("{size:>disk_w$}"),
                Style::default().fg(if group.safe_bytes > 0 {
                    theme::TEXT
                } else {
                    theme::MUTED
                }),
            ),
        ];
        if show_share {
            spans.push(Span::raw(" "));
            spans.extend(summary_share_bar(
                group.safe_bytes,
                summary.safe_bytes,
                share_w,
                glyphs,
            ));
        }
        lines.push(Line::from(spans));
        if show_description {
            lines.push(Line::from(Span::styled(
                format!(
                    "  {}",
                    truncate_chars(
                        group.group.explanation(),
                        usize::from(width).saturating_sub(2)
                    )
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    if summary.groups.len() > shown && lines.len() < usize::from(height) {
        lines.push(Line::from(Span::styled(
            format!(
                "{} {} more categories - press d for details",
                if ascii { "..." } else { "…" },
                summary.groups.len() - shown
            ),
            Style::default().fg(theme::MUTED),
        )));
    }

    if width >= 60 {
        let (_, _, _, _, free) = summary_disk_parts(summary, usage);
        let (_, _, _, untouched, _) = summary_disk_parts(summary, usage);
        let legend = [
            (
                glyphs.safe,
                "Safe to clean",
                summary.safe_bytes,
                theme::GREEN,
            ),
            (
                glyphs.decision,
                "Needs your decision",
                summary.review_bytes,
                theme::AMBER,
            ),
            (
                glyphs.kept,
                "Kept safe",
                summary.protected_bytes,
                theme::BLUE,
            ),
            (glyphs.untouched, "Not touched", untouched, theme::MUTED),
            (glyphs.free, "Free", free, theme::MUTED),
        ];
        let label_w = table_w.saturating_sub(12);
        for (glyph, label, bytes, color) in legend {
            lines.push(Line::from(vec![
                Span::styled(glyph.to_string(), Style::default().fg(color)),
                Span::raw(" "),
                Span::styled(
                    format!("{label:<label_w$}"),
                    Style::default().fg(theme::MUTED),
                ),
                Span::styled(
                    format!("{:>10}", super::guided::format_size(bytes)),
                    Style::default().fg(theme::TEXT),
                ),
            ]));
        }
    }
    (table_w, lines)
}

fn disk_usage_default() -> super::welcome::DiskUsage {
    super::welcome::DiskUsage {
        used_bytes: 0,
        total_bytes: 0,
    }
}

fn summary_disk_parts(
    summary: &super::cleanup_summary::CleanupSummary,
    usage: Option<super::welcome::DiskUsage>,
) -> (u64, u64, u64, u64, u64) {
    let usage = usage.unwrap_or_else(disk_usage_default);
    let safe = summary.safe_bytes.min(usage.used_bytes);
    let decision = summary
        .review_bytes
        .min(usage.used_bytes.saturating_sub(safe));
    let kept = summary
        .protected_bytes
        .min(usage.used_bytes.saturating_sub(safe + decision));
    let untouched = usage.used_bytes.saturating_sub(safe + decision + kept);
    let free = usage.total_bytes.saturating_sub(usage.used_bytes);
    (safe, decision, kept, untouched, free)
}

fn summary_disk_text(usage: super::welcome::DiskUsage) -> String {
    format!(
        "Your disk: {} used of {} ({}%)",
        super::guided::format_size(usage.used_bytes),
        super::guided::format_size(usage.total_bytes),
        super::welcome::used_percent(usage.used_bytes, usage.total_bytes)
    )
}

fn summary_disk_bar(
    summary: &super::cleanup_summary::CleanupSummary,
    usage: super::welcome::DiskUsage,
    width: u16,
) -> Line<'static> {
    let (safe, decision, kept, untouched, _) = summary_disk_parts(summary, Some(usage));
    let glyphs = super::guided::BarGlyphs::current();
    let segments = [
        super::bars::Segment {
            bytes: safe,
            glyph: glyphs.safe,
            color: Some(theme::GREEN),
        },
        super::bars::Segment {
            bytes: decision,
            glyph: glyphs.decision,
            color: Some(theme::AMBER),
        },
        super::bars::Segment {
            bytes: kept,
            glyph: glyphs.kept,
            color: Some(theme::BLUE),
        },
        super::bars::Segment {
            bytes: untouched,
            glyph: glyphs.untouched,
            color: Some(theme::MUTED),
        },
    ];
    guided_bar(usage.total_bytes, &segments, width, glyphs.free).0
}

#[allow(clippy::too_many_lines)] // one ordered summary layout
fn render_cleanup_summary(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    let summary = app.cleanup_summary();
    let usage = current_disk(app);
    let ascii = super::guided::ascii_glyphs();
    let mut header = vec![Line::from(Span::styled(
        if ascii {
            "CLEANFORGE  -  CLEANUP SUMMARY"
        } else {
            "CLEANFORGE  ·  CLEANUP SUMMARY"
        },
        Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    ))];
    if let Some(usage) = usage {
        header.push(Line::from(Span::styled(
            summary_disk_text(usage),
            Style::default().fg(theme::TEXT),
        )));
        if let Some(summary) = &summary {
            header.push(summary_disk_bar(
                summary,
                usage,
                area.width.saturating_sub(2),
            ));
        } else {
            header.push(Line::from(""));
        }
    } else {
        header.push(Line::from(Span::styled(
            "Disk usage unavailable",
            Style::default().fg(theme::MUTED),
        )));
        header.push(Line::from(""));
    }
    frame.render_widget(
        Paragraph::new(header).alignment(Alignment::Center),
        chunks[0],
    );

    let confirming = app.plan().is_confirming();
    let planning = app.plan().status().is_running();
    let executing = app.plan().is_executing();
    if let Some(summary) = summary.as_ref().filter(|summary| summary.has_safe_items())
        && !confirming
        && !planning
        && !executing
        && app.plan().error().is_none()
    {
        let (table_w, lines) = summary_table_lines(
            summary,
            usage,
            area.width,
            chunks[1].height,
            area.height,
            super::guided::BarGlyphs::current(),
        );
        let width = u16::try_from(table_w).unwrap_or(area.width).min(area.width);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: chunks[1].y,
            width,
            height: chunks[1].height,
        };
        frame.render_widget(Paragraph::new(lines), rect);
        render_summary_footer(
            frame, chunks[2], area.width, summary, confirming, executing, planning,
        );
        return;
    }

    let mut body: Vec<Line<'static>> = Vec::new();
    if let Some(_error) = app.plan().error() {
        body.push(Line::from(Span::styled(
            "Cleanup could not continue.",
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            super::guided::CLEANUP_FAILED,
            Style::default().fg(theme::TEXT),
        )));
    } else if confirming {
        if let Some((count, primary, allocated, names)) = plan_scope(app) {
            body.push(Line::from(Span::styled(
                format!("CLEAN {} ITEM(S)?", super::guided::format_count(count)),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            )));
            body.push(Line::from(Span::styled(
                format!(
                    "{} ({})",
                    super::guided::format_size(primary),
                    if allocated.is_some() {
                        "on disk"
                    } else {
                        "on disk (estimated)"
                    }
                ),
                Style::default().fg(theme::TEXT),
            )));
            if area.height >= 18 {
                body.push(Line::from(""));
            }
            body.push(Line::from(Span::styled(
                if area.height >= 18 {
                    "Nothing is deleted. Items move to a holding area and can be put back."
                } else {
                    "Nothing is deleted; items can be put back."
                },
                Style::default().fg(theme::MUTED),
            )));
            if !names.is_empty() {
                body.push(Line::from(Span::styled(
                    format!("Includes: {}", names.join(", ")),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if app.plan().excluded() > 0 {
                body.push(Line::from(Span::styled(
                    format!(
                        "{} item(s) were left alone for safety.",
                        super::guided::format_count(app.plan().excluded())
                    ),
                    Style::default().fg(theme::AMBER),
                )));
            }
            if area.height >= 18 {
                body.push(Line::from(""));
                body.push(Line::from(Span::styled(
                    "This is the exact approved scope. Confirm only if you agree.",
                    Style::default().fg(theme::TEXT),
                )));
            }
        }
    } else if executing {
        body.push(Line::from(Span::styled(
            "MOVING ITEMS TO THE HOLDING AREA",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(Span::styled(
            "Each item is checked again before it moves. Nothing is deleted.",
            Style::default().fg(theme::MUTED),
        )));
    } else if planning {
        body.push(Line::from(Span::styled(
            "PREPARING THE CLEANUP LIST",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(Span::styled(
            "Checking the items again. Nothing is moved yet.",
            Style::default().fg(theme::MUTED),
        )));
    } else if let Some(summary) = &summary {
        body.push(Line::from(Span::styled(
            "NOTHING SAFE TO CLEAN",
            Style::default().fg(theme::MUTED),
        )));
        body.push(Line::from(Span::styled(
            "Your disk has no safely cleanable items right now.",
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "{} safe item(s) · {} · {} kept-safe item(s) not included.",
                super::guided::format_count(summary.safe_items),
                super::guided::decision_phrase(summary.review_items),
                super::guided::format_count(summary.protected_items)
            ),
            Style::default().fg(theme::MUTED),
        )));
        if let Some(report) = app.discovery().report()
            && area.width >= 60
        {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "WHERE YOUR SPACE GOES",
                Style::default().fg(theme::AMBER),
            )));
            body.extend(where_space_lines(report, area.width, 4));
        }
    }

    render_body(frame, body, chunks[1]);
    if let Some(summary) = &summary {
        render_summary_footer(
            frame, chunks[2], area.width, summary, confirming, executing, planning,
        );
    } else {
        action_footer(frame, chunks[2], "[ ENTER ] Check my disk", "? help");
    }
}

fn render_summary_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    width: u16,
    summary: &super::cleanup_summary::CleanupSummary,
    confirming: bool,
    executing: bool,
    planning: bool,
) {
    if confirming {
        action_footer(
            frame,
            area,
            if width < 60 {
                "[Y] Yes   [N] No"
            } else {
                "[ Y ] Yes, clean safe items     [ N ] No"
            },
            "? help",
        );
    } else if executing {
        action_footer(
            frame,
            area,
            "Moving…",
            "c cancel at the next safety boundary   ·   ? help",
        );
    } else if planning {
        action_footer(frame, area, "Preparing…", "? help");
    } else if summary.has_safe_items() {
        action_footer(
            frame,
            area,
            "[ ENTER ] Clean safe files",
            "esc back   ·   d details   ·   ? help",
        );
    } else {
        action_footer(
            frame,
            area,
            "[ S ] Check again",
            "esc back   ·   d details   ·   ? help",
        );
    }
}

#[allow(clippy::too_many_lines)] // one result layout
fn render_cleanup_result(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    let compact = area.height < 20 || area.width < 60;
    let outcome = app.plan().outcome();
    let error = app.plan().error();
    let attention = app.plan().report().map_or(0, |report| {
        report
            .operations
            .iter()
            .filter(|outcome| {
                !matches!(
                    outcome.status,
                    crate::executor::OperationStatus::Quarantined { .. }
                )
            })
            .count()
    });
    let title = if error.is_some() || attention > 0 {
        ("CLEANUP NEEDS A LOOK", theme::AMBER)
    } else {
        ("CLEANUP COMPLETE", theme::GREEN)
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                title.0,
                Style::default().fg(title.1).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "Nothing was permanently deleted.",
                Style::default().fg(theme::MUTED),
            )),
        ])
        .alignment(Alignment::Center),
        chunks[0],
    );

    let mut body: Vec<Line<'static>> = Vec::new();
    if error.is_some() {
        body.push(Line::from(Span::styled(
            "The cleanup could not finish safely.",
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            super::guided::CLEANUP_INCOMPLETE,
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(""));
    }
    if let Some(outcome) = outcome {
        let report = &outcome.report;
        let moved = report.quarantined();
        let moved_bytes = crate::core::scan::primary_bytes(
            report.quarantined_apparent_bytes,
            report.quarantined_allocated_bytes,
        );
        let plan_primary = app.plan().plan().map_or(0, |plan| {
            crate::core::scan::primary_bytes(
                plan.estimated_apparent_bytes,
                plan.estimated_allocated_bytes,
            )
        });
        match outcome.freed_space() {
            crate::tui::cleanup::FreedSpace::NotFreedYet => {
                body.push(Line::from(Span::styled(
                    if moved == 0 {
                        "Nothing was moved.".to_owned()
                    } else {
                        format!(
                            "Moved {} item(s) ({}) to the holding area.",
                            super::guided::format_count(moved),
                            super::guided::format_size(moved_bytes)
                        )
                    },
                    Style::default()
                        .fg(theme::ACCENT)
                        .add_modifier(Modifier::BOLD),
                )));
                body.push(Line::from(Span::styled(
                    if compact {
                        "Not freed yet. Nothing was deleted."
                    } else {
                        "Disk space is not freed yet. Nothing was deleted."
                    },
                    Style::default().fg(theme::MUTED),
                )));
            }
            crate::tui::cleanup::FreedSpace::Measured(bytes) => {
                body.push(Line::from(Span::styled(
                    format!("Freed {} permanently.", super::guided::format_size(bytes)),
                    Style::default()
                        .fg(theme::GREEN)
                        .add_modifier(Modifier::BOLD),
                )));
            }
        }
        if !compact {
            body.push(Line::from(""));
        }
        if !compact
            && area.height >= 20
            && let (Some(usage), Some(before), Some(after)) =
                (current_disk(app), outcome.free_before, outcome.free_after)
        {
            let total = usage.total_bytes;
            let used_before = total.saturating_sub(before);
            let used_after = total.saturating_sub(after);
            let width = area.width.saturating_sub(4).clamp(8, 40);
            let glyphs = super::guided::BarGlyphs::current();
            let (before_bar, _) = guided_bar(
                total,
                &[super::bars::Segment {
                    bytes: used_before,
                    glyph: glyphs.untouched,
                    color: Some(theme::MUTED),
                }],
                width,
                glyphs.empty,
            );
            let (after_bar, _) = guided_bar(
                total,
                &[super::bars::Segment {
                    bytes: used_after,
                    glyph: glyphs.untouched,
                    color: Some(theme::MUTED),
                }],
                width,
                glyphs.empty,
            );
            body.push(Line::from(Span::styled(
                format!(
                    "YOUR DISK BEFORE  {} used · {} free",
                    super::guided::format_size(used_before),
                    super::guided::format_size(total.saturating_sub(used_before))
                ),
                Style::default().fg(theme::MUTED),
            )));
            body.push(before_bar);
            body.push(Line::from(Span::styled(
                format!(
                    "YOUR DISK AFTER  {} used · {} free",
                    super::guided::format_size(used_after),
                    super::guided::format_size(total.saturating_sub(used_after))
                ),
                Style::default().fg(theme::MUTED),
            )));
            body.push(after_bar);
            if super::bars::filled(width, used_before, total)
                == super::bars::filled(width, used_after, total)
            {
                body.push(Line::from(Span::styled(
                    "This cleanup is too small to show here.",
                    Style::default().fg(theme::MUTED),
                )));
            }
            body.push(Line::from(""));
        }
        let glyphs = super::guided::BarGlyphs::current();
        let width = area.width.saturating_sub(4).clamp(8, 40);
        let (moved_bar, _) = guided_bar(
            moved_bytes.max(1),
            &[super::bars::Segment {
                bytes: moved_bytes,
                glyph: glyphs.decision,
                color: Some(theme::AMBER),
            }],
            width,
            glyphs.empty,
        );
        body.push(Line::from(vec![
            Span::styled("MOVED  ", Style::default().fg(theme::AMBER)),
            Span::styled(
                if compact {
                    super::guided::format_size(moved_bytes)
                } else {
                    format!(
                        "{} (still on disk)",
                        super::guided::format_size(moved_bytes)
                    )
                },
                Style::default().fg(theme::TEXT),
            ),
        ]));
        body.push(moved_bar);
        match outcome.freed_space() {
            crate::tui::cleanup::FreedSpace::NotFreedYet => {
                let (freed_bar, _) = guided_bar(0, &[], width, glyphs.empty);
                body.push(Line::from(vec![
                    Span::styled("FREED  ", Style::default().fg(theme::MUTED)),
                    Span::styled(
                        if compact {
                            "not freed yet"
                        } else {
                            "not freed yet — items are in the holding area"
                        },
                        Style::default().fg(theme::MUTED),
                    ),
                ]));
                body.push(freed_bar);
            }
            crate::tui::cleanup::FreedSpace::Measured(bytes) => {
                let (freed_bar, _) = guided_bar(
                    bytes.max(1),
                    &[super::bars::Segment {
                        bytes,
                        glyph: glyphs.safe,
                        color: Some(theme::GREEN),
                    }],
                    width,
                    glyphs.empty,
                );
                body.push(Line::from(vec![
                    Span::styled("FREED  ", Style::default().fg(theme::GREEN)),
                    Span::styled(
                        format!("{} (measured)", super::guided::format_size(bytes)),
                        Style::default().fg(theme::GREEN),
                    ),
                ]));
                body.push(freed_bar);
            }
        }
        if compact {
            if attention > 0 {
                body.push(Line::from(Span::styled(
                    format!(
                        "{} need a look; press d for details.",
                        super::guided::format_count(attention)
                    ),
                    Style::default().fg(theme::AMBER),
                )));
            }
        } else {
            body.push(Line::from(""));
            match outcome.free_delta() {
            Some(delta) if delta > 0 => body.push(Line::from(Span::styled(
                format!(
                    "Free-space change during this run: +{} (measured; includes other activity).",
                    super::guided::format_size(u64::try_from(delta).unwrap_or(0))
                ),
                Style::default().fg(theme::MUTED),
            ))),
            Some(0) => body.push(Line::from(Span::styled(
                "Free-space change during this run: none (measured).",
                Style::default().fg(theme::MUTED),
            ))),
            Some(delta) => body.push(Line::from(Span::styled(
                format!(
                    "Free-space change during this run: {} lower (measured; includes other activity).",
                    super::guided::format_size(delta.unsigned_abs())
                ),
                Style::default().fg(theme::AMBER),
            ))),
            None => body.push(Line::from(Span::styled(
                "Free-space change during this run could not be measured.",
                Style::default().fg(theme::MUTED),
            ))),
        }
            body.push(Line::from(Span::styled(
                format!(
                    "Estimated cleanup size: {} (not freed space).",
                    super::guided::format_size(plan_primary)
                ),
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(Span::styled(
                format!(
                    "Moved items still use disk space: {} in the holding area.",
                    super::guided::format_size(moved_bytes)
                ),
                Style::default().fg(theme::MUTED),
            )));
            if attention > 0 {
                body.push(Line::from(Span::styled(
                    format!(
                        "{} item(s) need a look — press d for details.",
                        super::guided::format_count(attention)
                    ),
                    Style::default().fg(theme::AMBER),
                )));
            }
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "You can put items back from the holding area with r.",
                Style::default().fg(theme::MUTED),
            )));
        }
    } else if error.is_none() {
        body.push(Line::from(Span::styled(
            "No cleanup result is available.",
            Style::default().fg(theme::MUTED),
        )));
    }

    render_body(frame, body, chunks[1]);
    action_footer(
        frame,
        chunks[2],
        if area.width < 60 {
            "[ ENTER ] Done   [ R ] Put back"
        } else {
            "[ ENTER ] Done          [ R ] Put items back"
        },
        "d details   ·   ? help   ·   q quit",
    );
}

fn selected_volume(app: &App) -> Option<&crate::platform::VolumeInfo> {
    let root = app
        .default_request()
        .ok()
        .map(|request| request.root.as_path())?;
    app.volumes()
        .iter()
        .filter(|volume| root.starts_with(&volume.root))
        .max_by_key(|volume| volume.root.as_os_str().len())
}

#[allow(clippy::too_many_lines)] // one technical overview
fn render_advanced_overview(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (header, workflow, body, footer) = shell_layout(area);
    render_header(frame, header, app);
    render_workflow(frame, workflow, app);
    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).split(body);

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(Span::styled(
        "start here",
        Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    )));
    if app.status().is_running() || app.discovery().status().is_running() {
        lines.push(Line::from(Span::styled(
            "Scanning now… this is read-only and can be cancelled with c.",
            Style::default().fg(theme::AMBER),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Start read-only scan",
            Style::default().fg(theme::GREEN),
        )));
        lines.push(Line::from(Span::styled(
            "Press s to scan. Nothing is moved or deleted.",
            Style::default().fg(theme::TEXT),
        )));
        if app.result().is_some() {
            lines.push(Line::from(Span::styled(
                "Press d to find cleanup candidates. Still read-only.",
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    lines.push(Line::from(""));
    if let Some(report) = app.result() {
        lines.push(Line::from(format!(
            "Last scan: {} files · {} directories · {}",
            report.summary.files,
            report.summary.directories,
            format_bytes(report.summary.primary_bytes())
        )));
        lines.push(Line::from(Span::styled(
            format!(
                "Access problems: {}   Largest directory: {}",
                report.summary.errors,
                report.summary.top_directories.first().map_or_else(
                    || "-".to_owned(),
                    |directory| {
                        format!(
                            "{} ({})",
                            directory.path.display(),
                            format_bytes(directory.primary_bytes())
                        )
                    }
                )
            ),
            Style::default().fg(theme::MUTED),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "No scan performed yet.",
            Style::default().fg(theme::MUTED),
        )));
    }
    if let Some(discovery) = app.discovery().report() {
        lines.push(Line::from(format!(
            "Cleanup candidates: {} · estimated eligible {}",
            discovery.summary.candidates,
            format_bytes(crate::core::scan::primary_bytes(
                discovery.summary.eligible_apparent_bytes,
                discovery.summary.eligible_allocated_bytes,
            ))
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("overview"))
            .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let storage = selected_volume(app).map_or_else(
        || vec![Line::from("Selected volume unavailable")],
        |volume| {
            vec![
                Line::from(format!("Location  {}", volume.root.display())),
                Line::from(format!(
                    "Total {} · Used {} · Free {}",
                    format_bytes(volume.total_bytes),
                    format_bytes(volume.used_bytes),
                    format_bytes(volume.available_bytes)
                )),
            ]
        },
    );
    frame.render_widget(
        Paragraph::new(storage)
            .block(block("storage"))
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
    render_context_footer(frame, footer, app);
}

#[allow(clippy::too_many_lines)] // one holding-area layout
fn render_holding(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    let held: Vec<&crate::quarantine::OperationRecord> = app
        .quarantine()
        .operations()
        .iter()
        .filter(|operation| operation.state == crate::quarantine::OperationState::Quarantined)
        .collect();
    let (count, bytes) = app.held_summary();
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "HOLDING AREA",
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                if held.is_empty() {
                    "Nothing is in the holding area.".to_owned()
                } else {
                    format!(
                        "{} item(s) · {} — nothing is deleted",
                        super::guided::format_count(count),
                        super::guided::format_size(bytes)
                    )
                },
                Style::default().fg(theme::MUTED),
            )),
        ])
        .alignment(Alignment::Center),
        chunks[0],
    );

    let mut body: Vec<Line<'static>> = Vec::new();
    if let Some(error) = app.quarantine().error() {
        body.push(Line::from(Span::styled(
            super::guided::plain_restore_error(error),
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(""));
    }
    if held.is_empty() {
        body.push(Line::from(Span::styled(
            "Moved items wait here. You can put them back whenever you want.",
            Style::default().fg(theme::MUTED),
        )));
    } else if app.quarantine().is_confirming_restore() {
        let selected = app
            .quarantine()
            .selected()
            .min(held.len().saturating_sub(1));
        let item = held[selected];
        body.push(Line::from(Span::styled(
            "Put this item back?",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(format!(
            "{} · {}",
            super::guided::friendly_location(&item.original_path),
            super::guided::format_size(crate::core::scan::primary_bytes(
                item.actual_bytes.unwrap_or(item.expected_bytes),
                item.actual_allocated_bytes,
            ))
        )));
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            "If something already exists in its original place, nothing is overwritten.",
            Style::default().fg(theme::MUTED),
        )));
    } else {
        let selected = app
            .quarantine()
            .selected()
            .min(held.len().saturating_sub(1));
        let visible = usize::from(chunks[1].height.saturating_sub(2)).max(1);
        let offset = selected.saturating_sub(visible.saturating_sub(1));
        for (index, item) in held.iter().enumerate().skip(offset).take(visible) {
            let marker = if index == selected { ">" } else { " " };
            let color = if index == selected {
                theme::ACCENT
            } else {
                theme::TEXT
            };
            body.push(Line::from(Span::styled(
                format!(
                    "{marker} Held item {} · {} · {}",
                    index + 1,
                    super::guided::friendly_location(&item.original_path),
                    super::guided::format_size(crate::core::scan::primary_bytes(
                        item.actual_bytes.unwrap_or(item.expected_bytes),
                        item.actual_allocated_bytes,
                    ))
                ),
                Style::default().fg(color),
            )));
        }
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            "Put back never overwrites an existing file.",
            Style::default().fg(theme::MUTED),
        )));
    }
    render_body(frame, body, chunks[1]);

    if app.quarantine().is_confirming_restore() {
        action_footer(
            frame,
            chunks[2],
            if area.width < 60 {
                "[Y] Yes   [N] No"
            } else {
                "[ Y ] Yes, put it back     [ N ] No"
            },
            "? help",
        );
    } else if held.is_empty() {
        action_footer(
            frame,
            chunks[2],
            "esc back",
            "d details   ·   ? help   ·   q quit",
        );
    } else {
        action_footer(
            frame,
            chunks[2],
            "[ R ] Put back",
            "esc back   ·   d details   ·   ? help",
        );
    }
}

#[allow(clippy::too_many_lines)] // explicit scan-results layout
fn render_results(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (header, workflow, body, footer) = shell_layout(area);
    render_header(frame, header, app);
    render_workflow(frame, workflow, app);
    let Some(report) = app.result() else {
        let lines = match app.status() {
            ScanStatus::Running { .. } => vec![
                Line::from(Span::styled(
                    "Scanning now… results will appear here.",
                    Style::default().fg(theme::ACCENT),
                )),
                Line::from(Span::styled(
                    "This is read-only and can be cancelled with c.",
                    Style::default().fg(theme::MUTED),
                )),
            ],
            ScanStatus::Failed { message } => vec![
                Line::from(Span::styled(
                    format!("The scan failed: {message}"),
                    Style::default().fg(theme::RED),
                )),
                Line::from(Span::styled(
                    "Press s to try again.",
                    Style::default().fg(theme::MUTED),
                )),
            ],
            _ => vec![
                Line::from(Span::styled(
                    "No scan performed yet.",
                    Style::default().fg(theme::TEXT),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Press s to start a read-only scan. Nothing is moved or deleted.",
                    Style::default().fg(theme::MUTED),
                )),
            ],
        };
        frame.render_widget(
            Paragraph::new(lines)
                .block(block("scan results"))
                .wrap(Wrap { trim: true }),
            body,
        );
        render_context_footer(frame, footer, app);
        return;
    };

    let summary_height = 7.min(body.height);
    let candidates_height = 5.min(body.height.saturating_sub(summary_height));
    let chunks = Layout::vertical([
        Constraint::Length(summary_height),
        Constraint::Length(candidates_height),
        Constraint::Min(0),
    ])
    .split(body);
    let summary = &report.summary;
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Files inspected        ", Style::default().fg(theme::MUTED)),
            Span::styled(summary.files.to_string(), Style::default().fg(theme::TEXT)),
            Span::styled(
                "   Directories inspected  ",
                Style::default().fg(theme::MUTED),
            ),
            Span::styled(
                summary.directories.to_string(),
                Style::default().fg(theme::TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("On-disk size           ", Style::default().fg(theme::MUTED)),
            Span::styled(
                format_bytes(summary.primary_bytes()),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled(
                format!(
                    "  ({}; apparent {})",
                    crate::core::scan::size_basis(summary.allocated_bytes),
                    format_bytes(summary.apparent_bytes)
                ),
                Style::default().fg(theme::MUTED),
            ),
            Span::styled("   Access problems  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                summary.errors.to_string(),
                Style::default().fg(if summary.errors > 0 {
                    theme::AMBER
                } else {
                    theme::GREEN
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Duration               ", Style::default().fg(theme::MUTED)),
            Span::styled(
                format!("{} ms", summary.duration_ms),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled("   Deepest directory  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                summary.max_observed_depth.to_string(),
                Style::default().fg(theme::TEXT),
            ),
        ]),
        Line::from(Span::styled(
            if summary.cancelled {
                "This scan was cancelled; totals are partial."
            } else {
                "Scanning and reviewing are read-only."
            },
            Style::default().fg(if summary.cancelled {
                theme::AMBER
            } else {
                theme::MUTED
            }),
        )),
    ];
    if summary.errors > 0 {
        lines.push(Line::from(Span::styled(
            "Some locations could not be read; see access problems below.",
            Style::default().fg(theme::AMBER),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("scan results"))
            .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let mut candidate_lines = Vec::new();
    if let Some(discovery) = app.discovery().report() {
        candidate_lines.push(Line::from(vec![
            Span::styled("Cleanup candidates  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                discovery.summary.candidates.to_string(),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled("   ready to review  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                discovery.summary.planning_eligible.to_string(),
                Style::default().fg(theme::GREEN),
            ),
            Span::styled("   needs review  ", Style::default().fg(theme::MUTED)),
            Span::styled(
                discovery.summary.review_required.to_string(),
                Style::default().fg(theme::AMBER),
            ),
        ]));
        candidate_lines.push(Line::from(vec![
            Span::styled(
                "Estimated total file size  ",
                Style::default().fg(theme::MUTED),
            ),
            Span::styled(
                format_bytes(crate::core::scan::primary_bytes(
                    discovery.summary.eligible_apparent_bytes,
                    discovery.summary.eligible_allocated_bytes,
                )),
                Style::default().fg(theme::TEXT),
            ),
            Span::styled(
                "   This is an estimate, not recovered space.",
                Style::default().fg(theme::MUTED),
            ),
        ]));
        candidate_lines.push(Line::from(Span::styled(
            "Press p to prepare a plan; nothing moves until you approve it.",
            Style::default().fg(theme::ACCENT),
        )));
    } else {
        candidate_lines.push(Line::from(Span::styled(
            "No candidate review yet.",
            Style::default().fg(theme::MUTED),
        )));
        candidate_lines.push(Line::from(Span::styled(
            "Press d to find cleanup candidates. This is still read-only.",
            Style::default().fg(theme::ACCENT),
        )));
        candidate_lines.push(Line::from(Span::styled(
            "Estimated cleanup sizes appear after candidate review; estimates are not recovered space.",
            Style::default().fg(theme::MUTED),
        )));
    }
    frame.render_widget(
        Paragraph::new(candidate_lines)
            .block(block("potential cleanup"))
            .wrap(Wrap { trim: true }),
        chunks[1],
    );

    let mut warning_lines = Vec::new();
    if report.summary.warnings.is_empty() {
        warning_lines.push(Line::from(Span::styled(
            "No access problems were reported.",
            Style::default().fg(theme::GREEN),
        )));
    } else {
        warning_lines.push(Line::from(Span::styled(
            format!(
                "{} location(s) could not be fully inspected:",
                report.summary.warnings.len()
            ),
            Style::default().fg(theme::AMBER),
        )));
        for warning in report.summary.warnings.iter().take(6) {
            warning_lines.push(Line::from(vec![
                Span::styled("  ", Style::default().fg(theme::MUTED)),
                Span::styled(
                    warning.path.display().to_string(),
                    Style::default().fg(theme::TEXT),
                ),
                Span::styled(
                    format!(" — {}", warning.message),
                    Style::default().fg(theme::MUTED),
                ),
            ]));
        }
        if report.summary.warnings.len() > 6 {
            warning_lines.push(Line::from(Span::styled(
                format!("  … {} more", report.summary.warnings.len() - 6),
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    if !report.summary.top_directories.is_empty() {
        warning_lines.push(Line::from(""));
        warning_lines.push(Line::from(Span::styled(
            "Largest directories (technical detail)",
            Style::default().fg(theme::ACCENT),
        )));
        for directory in report.summary.top_directories.iter().take(5) {
            warning_lines.push(Line::from(vec![
                Span::styled("  ", Style::default().fg(theme::MUTED)),
                Span::styled(
                    format!(
                        "{:<10}{}",
                        format_bytes(directory.primary_bytes()),
                        if directory.is_sparse() {
                            " sparse "
                        } else {
                            "        "
                        }
                    ),
                    Style::default().fg(theme::TEXT),
                ),
                Span::styled(
                    directory.path.display().to_string(),
                    Style::default().fg(theme::MUTED),
                ),
            ]));
        }
    }
    if report.summary.is_sparse() {
        warning_lines.push(Line::from(Span::styled(
            format!(
                "Sparse warning: apparent {} is far above allocated {}; allocated is used for reporting.",
                format_bytes(report.summary.apparent_bytes),
                format_bytes(report.summary.allocated_bytes.unwrap_or(0))
            ),
            Style::default().fg(theme::AMBER),
        )));
    }
    if report.summary.shared_apparent_bytes > 0 {
        warning_lines.push(Line::from(Span::styled(
            format!(
                "Shared hard links: {} apparent; candidate estimates exclude it because it may not free space.",
                format_bytes(report.summary.shared_apparent_bytes)
            ),
            Style::default().fg(theme::MUTED),
        )));
    }
    if report.summary.hardlink_tracking_truncated {
        warning_lines.push(Line::from(Span::styled(
            "Hard-link tracking limit reached; totals may count some shared data more than once.",
            Style::default().fg(theme::AMBER),
        )));
    }
    frame.render_widget(
        Paragraph::new(warning_lines)
            .block(block("access problems and details"))
            .wrap(Wrap { trim: true }),
        chunks[2],
    );
    render_context_footer(frame, footer, app);
}

fn render_discovery(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (header, workflow, body, footer) = shell_layout(area);
    render_header(frame, header, app);
    render_workflow(frame, workflow, app);
    let height = body.height;
    let summary = 5.min(height);
    let details = height.saturating_sub(summary).min(10);
    let table = height.saturating_sub(summary + details);
    let chunks = Layout::vertical([
        Constraint::Length(summary),
        Constraint::Length(table),
        Constraint::Length(details),
    ])
    .split(body);
    render_discovery_summary(frame, chunks[0], app);
    render_candidate_table(frame, chunks[1], app);
    render_candidate_details(frame, chunks[2], app);
    render_context_footer(frame, footer, app);
}

struct Shortcut {
    key: &'static str,
    action: &'static str,
    detail: &'static str,
}

fn any_quarantined(app: &App) -> bool {
    app.quarantine()
        .operations()
        .iter()
        .any(|operation| operation.state == crate::quarantine::OperationState::Quarantined)
}

fn any_restored(app: &App) -> bool {
    app.quarantine()
        .operations()
        .iter()
        .any(|operation| operation.state == crate::quarantine::OperationState::Restored)
}

#[allow(clippy::too_many_lines)] // one contextual shortcut table
fn context_shortcuts(app: &App) -> Vec<Shortcut> {
    let mut shortcuts = vec![Shortcut {
        key: "?",
        action: "help",
        detail: "Show every shortcut and the safety rules for this screen.",
    }];
    match app.view() {
        View::Overview => {
            if app.status().is_running() || app.discovery().status().is_running() {
                shortcuts.push(Shortcut {
                    key: "c",
                    action: "cancel",
                    detail: "Stop the read-only scan. Partial results are reported honestly.",
                });
            } else {
                shortcuts.push(Shortcut {
                    key: "enter",
                    action: "scan or review",
                    detail: "Check for safe cleanup items or review the latest result. Nothing changes without approval.",
                });
            }
            if app.cleanup_summary().is_some() || app.result().is_some() {
                shortcuts.push(Shortcut {
                    key: "d",
                    action: "details",
                    detail: "Open the technical list without changing anything.",
                });
            }
        }
        View::Results => {
            if app.status().is_running() {
                shortcuts.push(Shortcut {
                    key: "c",
                    action: "cancel",
                    detail: "Stop the read-only scan. Partial results are reported honestly.",
                });
            } else {
                shortcuts.push(Shortcut {
                    key: "s",
                    action: "rescan",
                    detail: "Run another read-only scan.",
                });
            }
            if app.result().is_some() {
                shortcuts.push(Shortcut {
                    key: "d",
                    action: "find",
                    detail: "Find cleanup candidates from this completed scan. Read-only.",
                });
            }
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "scroll",
                detail: "Move through the largest-directory list.",
            });
        }
        View::Discovery => {
            if app.discovery().status().is_running() {
                shortcuts.push(Shortcut {
                    key: "c",
                    action: "cancel",
                    detail: "Stop finding candidates. This is read-only.",
                });
            }
            if app.plan().is_executing() {
                shortcuts.push(Shortcut {
                    key: "c",
                    action: "cancel",
                    detail: "Stop after the current safety boundary; moved items remain quarantined.",
                });
            }
            let confirming = app.plan().is_confirming();
            if confirming {
                shortcuts.push(Shortcut {
                    key: "y/n",
                    action: "approve/cancel",
                    detail: "Approve or decline moving the listed items into quarantine.",
                });
            } else {
                if app.discovery().report().is_some() && !app.plan().is_executing() {
                    shortcuts.push(Shortcut {
                        key: "p",
                        action: "plan",
                        detail: "Prepare a plan. A plan only proposes items; it moves nothing.",
                    });
                }
                if app.plan().plan().is_some()
                    && app.plan().report().is_none()
                    && !app.plan().is_executing()
                {
                    shortcuts.push(Shortcut {
                        key: "e",
                        action: "quarantine",
                        detail: "Ask for explicit approval to move the listed items into quarantine.",
                    });
                }
            }
            if app.plan().plan().is_none() && app.discovery().report().is_some() {
                shortcuts.push(Shortcut {
                    key: "f",
                    action: "filter",
                    detail: "Filter the candidate list by category.",
                });
                shortcuts.push(Shortcut {
                    key: "o",
                    action: "sort",
                    detail: "Change candidate ordering.",
                });
                shortcuts.push(Shortcut {
                    key: "w",
                    action: "warnings",
                    detail: "Show or hide candidate warnings.",
                });
            }
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "select",
                detail: "Move the selection through candidates or plan items.",
            });
        }
        View::Quarantine => {
            if any_quarantined(app) {
                shortcuts.push(Shortcut {
                    key: "r",
                    action: "restore",
                    detail: "Move the selected quarantined item back. Never overwrites an existing path.",
                });
            }
            shortcuts.push(Shortcut {
                key: "R",
                action: "recovery",
                detail: "Reconcile interrupted work. Never restores automatically.",
            });
            shortcuts.push(Shortcut {
                key: "i",
                action: "details",
                detail: "Show technical details for the selected operation.",
            });
            shortcuts.push(Shortcut {
                key: "u",
                action: "refresh",
                detail: "Reload quarantine state.",
            });
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "select",
                detail: "Move through quarantined operations.",
            });
        }
        View::Summary => {
            if app.plan().is_confirming() {
                shortcuts.push(Shortcut {
                    key: "y/n",
                    action: "confirm/cancel",
                    detail: "Approve or decline the exact cleanup scope shown on screen.",
                });
            } else if app.plan().plan().is_some() {
                shortcuts.push(Shortcut {
                    key: "enter",
                    action: "confirm",
                    detail: "Review the explicit cleanup confirmation.",
                });
            } else {
                shortcuts.push(Shortcut {
                    key: "enter",
                    action: "clean",
                    detail: "Prepare a plan from safe items and show the confirmation.",
                });
            }
            shortcuts.push(Shortcut {
                key: "d",
                action: "details",
                detail: "Open the technical candidate list.",
            });
        }
        View::Outcome => {
            shortcuts.push(Shortcut {
                key: "enter",
                action: "done",
                detail: "Return to the home screen.",
            });
            shortcuts.push(Shortcut {
                key: "r",
                action: "restore",
                detail: "Open the quarantine list to restore items.",
            });
            shortcuts.push(Shortcut {
                key: "d",
                action: "details",
                detail: "Open the technical candidate list.",
            });
        }
        View::Holding => {
            shortcuts.push(Shortcut {
                key: "r",
                action: "put back",
                detail: "Put the selected held item back. Never overwrites an existing path.",
            });
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "select",
                detail: "Move through held items.",
            });
        }
        View::Sqlite => {
            shortcuts.push(Shortcut {
                key: "u",
                action: "refresh",
                detail: "Re-run the read-only SQLite inspection.",
            });
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "scroll",
                detail: "Scroll the inspection report.",
            });
        }
    }
    if !matches!(app.view(), View::Summary | View::Outcome) {
        shortcuts.push(Shortcut {
            key: "tab",
            action: "next",
            detail: "Move to the next technical workflow screen.",
        });
    }
    shortcuts.push(Shortcut {
        key: "q",
        action: "quit",
        detail: "Close the dashboard. Running work is cancelled at its next safety boundary.",
    });
    shortcuts
}

fn render_context_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let shortcuts = context_shortcuts(app);
    let hints: Vec<(&str, &str)> = shortcuts
        .iter()
        .map(|shortcut| (shortcut.key, shortcut.action))
        .collect();
    render_hints(frame, area, &hints);
}

fn shell_layout(area: Rect) -> (Rect, Rect, Rect, Rect) {
    let height = area.height;
    let header = 3.min(height);
    let workflow = 2.min(height.saturating_sub(header));
    let footer = u16::from(height > header + workflow);
    let body = height.saturating_sub(header + workflow + footer);
    let chunks = Layout::vertical([
        Constraint::Length(header),
        Constraint::Length(workflow),
        Constraint::Length(body),
        Constraint::Length(footer),
    ])
    .split(area);
    (chunks[0], chunks[1], chunks[2], chunks[3])
}

fn render_workflow(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let scan_done = app.result().is_some();
    let review_done = app.discovery().report().is_some();
    let plan_done = app.plan().plan().is_some();
    let plan_pending = plan_done && app.plan().report().is_none();
    let quarantine_done = (any_quarantined(app)
        && (app.view() == View::Quarantine || !plan_pending))
        || any_restored(app)
        || app.plan().report().is_some();
    let restore_done = any_restored(app);

    let mut spans: Vec<Span<'static>> = Vec::new();
    let stages = [
        ("1 Scan", scan_done, true),
        ("2 Review", review_done, scan_done),
        ("3 Plan", plan_done, review_done),
        ("4 Quarantine", quarantine_done, plan_done),
        ("5 Restore", restore_done, any_quarantined(app)),
    ];
    let current = match app.view() {
        View::Overview | View::Results | View::Sqlite => 0,
        View::Discovery if plan_done => 2,
        View::Discovery | View::Summary => 1,
        View::Quarantine if any_quarantined(app) => 4,
        View::Quarantine | View::Outcome | View::Holding => 3,
    };
    for (index, (label, done, available)) in stages.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("  "));
        }
        let (mark, color) = if *done {
            ("[done]", theme::GREEN)
        } else if !*available {
            ("[locked]", theme::MUTED)
        } else if index == current {
            ("[now]", theme::ACCENT)
        } else {
            ("[next]", theme::AMBER)
        };
        spans.push(Span::styled(
            format!("{label} {mark}"),
            Style::default().fg(color),
        ));
    }

    let next = app.notice().map_or_else(
        || {
            if app.status().is_running() {
                "Scanning now… this is read-only and can be cancelled with c.".to_owned()
            } else if app.discovery().status().is_running() {
                "Finding cleanup candidates… this is read-only.".to_owned()
            } else if app.plan().status().is_running() {
                "Preparing and verifying the plan… nothing is moved.".to_owned()
            } else if app.result().is_none() {
                "Next: press s to start a read-only scan. Nothing is changed.".to_owned()
            } else if app.discovery().report().is_none() {
                "Next: press d to find cleanup candidates. Still read-only.".to_owned()
            } else if app.plan().plan().is_none() {
                "Next: press p to build a plan. A plan moves nothing.".to_owned()
            } else if app.view() == View::Quarantine && any_quarantined(app) {
                "Next: press r to restore the selected item, or i for details.".to_owned()
            } else if plan_pending {
                "Next: press e to review the plan, then y to quarantine approved items.".to_owned()
            } else if any_quarantined(app) {
                "Next: tab to Quarantine / Restore, or press r to restore an item.".to_owned()
            } else {
                "Review complete. Nothing is waiting to be restored.".to_owned()
            }
        },
        |notice| format!("Note: {notice}"),
    );
    let lines = vec![
        Line::from(spans),
        Line::from(Span::styled(next, Style::default().fg(theme::MUTED))),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().bg(theme::PANEL))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn guided_shortcuts(app: &App) -> Vec<(&'static str, &'static str)> {
    match app.view() {
        View::Summary => vec![
            ("enter", "continue"),
            ("y", "yes, move the listed items"),
            ("n", "no, go back"),
            ("d", "details"),
            ("q", "quit"),
        ],
        View::Outcome => vec![
            ("enter", "done"),
            ("r", "put items back"),
            ("d", "details"),
            ("q", "quit"),
        ],
        View::Holding => vec![
            ("r", "put the selected item back"),
            ("y", "yes"),
            ("n", "no"),
            ("esc", "back"),
            ("d", "details"),
            ("q", "quit"),
        ],
        _ => vec![
            ("enter", "check my disk or review safe items"),
            ("r", "put items back"),
            ("d", "details"),
            ("a", "advanced technical screens"),
            ("q", "quit"),
        ],
    }
}

fn render_guided_help(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut lines = vec![
        Line::from(Span::styled(
            "Help",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled("Keys", Style::default().fg(theme::AMBER))),
    ];
    for (key, action) in guided_shortcuts(app) {
        lines.push(Line::from(format!("  {key:<10} {action}")));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Words used here",
        Style::default().fg(theme::AMBER),
    )));
    for line in [
        "  Holding area: where moved items wait. Nothing is deleted.",
        "  Kept safe: CleanForge does not touch it.",
        "  Needs your decision: CleanForge leaves it alone.",
        "  On disk: the space an item actually uses.",
    ] {
        lines.push(Line::from(Span::styled(
            line,
            Style::default().fg(theme::MUTED),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Safety",
        Style::default().fg(theme::AMBER),
    )));
    for line in [
        "  Checking only looks. Nothing changes.",
        "  Nothing is deleted.",
        "  Moved items wait in the holding area and can be put back.",
        "  Put back never overwrites an existing file.",
        "  Estimated and moved sizes are not freed space.",
    ] {
        lines.push(Line::from(Span::styled(
            line,
            Style::default().fg(theme::MUTED),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press ? or Esc to close help.",
        Style::default().fg(theme::MUTED),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("help"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_help(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut lines = vec![
        Line::from(Span::styled(
            format!("Keyboard help — {}", app.view().label()),
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for shortcut in context_shortcuts(app) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:<10}", shortcut.key),
                Style::default().fg(theme::ACCENT),
            ),
            Span::styled(shortcut.action.to_owned(), Style::default().fg(theme::TEXT)),
            Span::styled(
                format!("  {}", shortcut.detail),
                Style::default().fg(theme::MUTED),
            ),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Safety",
        Style::default()
            .fg(theme::AMBER)
            .add_modifier(Modifier::BOLD),
    )));
    for line in [
        "Scan and review are read-only.",
        "A plan proposes changes; it does not move anything.",
        "Quarantine moves only the items you explicitly approve.",
        "Quarantine is reversible and is not permanent deletion.",
        "Restore never overwrites an existing path.",
        "Estimated and quarantined sizes are never reported as recovered space.",
    ] {
        lines.push(Line::from(Span::styled(
            format!("  • {line}"),
            Style::default().fg(theme::MUTED),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press ? or Esc to close help.",
        Style::default().fg(theme::MUTED),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block("help / safety"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let (status, root) = match app.view() {
        View::Overview => (
            app.status(),
            app.default_request()
                .map_or_else(std::borrow::ToOwned::to_owned, |request| {
                    request.root.display().to_string()
                }),
        ),
        View::Results => (
            app.status(),
            app.result().map_or_else(
                || "no scan performed yet".to_owned(),
                |report| report.summary.root.display().to_string(),
            ),
        ),
        View::Summary | View::Outcome => {
            if app.plan().status().is_running() || app.plan().report().is_some() {
                (
                    app.plan().status(),
                    app.discovery().report().map_or_else(
                        || "selected location".to_owned(),
                        |report| report.root.display().to_string(),
                    ),
                )
            } else {
                (
                    app.status(),
                    app.discovery().report().map_or_else(
                        || "selected location".to_owned(),
                        |report| report.root.display().to_string(),
                    ),
                )
            }
        }
        View::Discovery => {
            if app.plan().plan().is_some() {
                (
                    app.plan().status(),
                    app.plan()
                        .plan()
                        .map_or_else(|| "no plan".to_owned(), |plan| plan.root.clone()),
                )
            } else {
                (app.discovery().status(), app.discovery().scope_label())
            }
        }
        View::Quarantine => (app.status(), "quarantine manager".to_owned()),
        View::Sqlite => (app.status(), "sqlite inspection".to_owned()),
        View::Holding => (app.status(), "holding area".to_owned()),
    };

    let (label, color) = status_style(app.view(), status);

    let line = Line::from(vec![
        Span::styled(
            "CleanForge",
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  {}", app.view().label()),
            Style::default().fg(theme::MUTED),
        ),
        Span::raw("   "),
        Span::styled(
            format!(" {label} "),
            Style::default().bg(color).fg(theme::BACKGROUND),
        ),
        Span::raw("   "),
        Span::styled(root, Style::default().fg(theme::MUTED)),
    ]);

    frame.render_widget(
        Paragraph::new(line)
            .block(block("dashboard"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn status_style(view: View, status: &ScanStatus) -> (&'static str, ratatui::style::Color) {
    let color = match status {
        ScanStatus::Idle => theme::MUTED,
        ScanStatus::Running { .. } => theme::ACCENT,
        ScanStatus::Finished { cancelled: false } => theme::GREEN,
        ScanStatus::Finished { cancelled: true } => theme::AMBER,
        ScanStatus::Failed { .. } => theme::RED,
    };
    let label = match (view, status) {
        (View::Discovery, ScanStatus::Idle) => "no review yet",
        (View::Discovery, ScanStatus::Running { .. }) => "reviewing",
        (View::Discovery, ScanStatus::Finished { cancelled: false }) => "review complete",
        (View::Discovery, ScanStatus::Finished { cancelled: true }) => "review cancelled",
        (View::Discovery, ScanStatus::Failed { .. }) => "review failed",
        (View::Quarantine, _) => "quarantine",
        (View::Sqlite, _) => "sqlite inspection",
        (_, ScanStatus::Idle) => "no scan yet",
        (_, ScanStatus::Running { .. }) => "scanning",
        (_, ScanStatus::Finished { cancelled: false }) => "scan complete",
        (_, ScanStatus::Finished { cancelled: true }) => "scan cancelled",
        (_, ScanStatus::Failed { .. }) => "scan failed",
    };
    (label, color)
}

fn render_discovery_summary(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let discovery = app.discovery();
    let mut lines: Vec<Line<'_>> = Vec::with_capacity(3);

    let status_line = match discovery.status() {
        ScanStatus::Idle => "press d to find cleanup candidates".to_owned(),
        ScanStatus::Running { .. } => "finding cleanup candidates…".to_owned(),
        ScanStatus::Finished { cancelled: false } => "candidate review complete".to_owned(),
        ScanStatus::Finished { cancelled: true } => {
            "candidate review cancelled — results are partial".to_owned()
        }
        ScanStatus::Failed { message } => format!("candidate review failed: {message}"),
    };
    let status_color = match discovery.status() {
        ScanStatus::Finished { cancelled: false } => theme::GREEN,
        ScanStatus::Finished { cancelled: true } => theme::AMBER,
        ScanStatus::Failed { .. } => theme::RED,
        _ => theme::TEXT,
    };
    lines.push(Line::from(Span::styled(
        status_line,
        Style::default().fg(status_color),
    )));

    let snapshot = discovery.progress().snapshot();
    let (files, directories, warnings) = discovery.report().map_or(
        (snapshot.files, snapshot.directories, snapshot.errors),
        |report| {
            (
                report.stats.files_scanned,
                report.stats.directories_scanned,
                report.stats.errors,
            )
        },
    );
    lines.push(Line::from(vec![
        counter("files", files),
        Span::raw("   "),
        counter("directories", directories),
        Span::raw("   "),
        counter("warnings", warnings),
        Span::raw("   "),
        Span::styled(
            format!("filter {}", discovery.filter_label()),
            Style::default().fg(theme::MUTED),
        ),
        Span::raw("   "),
        Span::styled(
            format!("sort {}", discovery.sort().label()),
            Style::default().fg(theme::MUTED),
        ),
    ]));

    if let Some(report) = discovery.report() {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} candidates", report.summary.candidates),
                Style::default().fg(theme::TEXT),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "{} ready to review / {} need review / {} protected",
                    report.summary.planning_eligible,
                    report.summary.review_required,
                    report.summary.protected
                ),
                Style::default().fg(theme::MUTED),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "estimated total file size {} (not recovered space)",
                    format_bytes(crate::core::scan::primary_bytes(
                        report.summary.eligible_apparent_bytes,
                        report.summary.eligible_allocated_bytes,
                    ))
                ),
                Style::default().fg(theme::MUTED),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "no candidates found yet",
            Style::default().fg(theme::MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("find cleanup candidates"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_candidate_table(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let candidates = app.discovery().visible();
    if candidates.is_empty() {
        let hint = if app.discovery().report().is_some() {
            "no candidates match the current filter"
        } else {
            "no candidates yet — press d to find them"
        };
        frame.render_widget(
            Paragraph::new(Span::styled(hint, Style::default().fg(theme::MUTED)))
                .block(block("review candidates")),
            area,
        );
        return;
    }

    let visible = usize::from(area.height.saturating_sub(3)).max(1);
    let selected = app.discovery().selected().min(candidates.len() - 1);
    let offset = selected.saturating_sub(visible - 1);

    let rows: Vec<Row<'_>> = candidates
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .map(|(index, candidate)| {
            let style = if index == selected {
                Style::default()
                    .bg(theme::BORDER)
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme::TEXT)
            };
            let mut cells = vec![
                Cell::from(format_bytes(candidate.primary_size())),
                Cell::from(Span::styled(
                    risk_label(candidate.risk),
                    Style::default().fg(risk_color(candidate.risk)),
                )),
                Cell::from(eligibility_label(candidate.eligibility)),
                Cell::from(candidate.category.as_str()),
                Cell::from(
                    candidate
                        .application
                        .map_or("-", |application| application.as_str()),
                ),
                Cell::from(candidate.path().display().to_string()),
            ];
            if area.width < 90 {
                cells = vec![
                    Cell::from(format_bytes(candidate.primary_size())),
                    Cell::from(candidate.category.as_str()),
                    Cell::from(candidate.path().display().to_string()),
                ];
            }
            Row::new(cells).style(style)
        })
        .collect();

    let compact = area.width < 90;
    let header = if compact {
        Row::new(vec![
            Cell::from("Total size"),
            Cell::from("Kind"),
            Cell::from("Location"),
        ])
    } else {
        Row::new(vec![
            Cell::from("Total size"),
            Cell::from("Risk"),
            Cell::from("Review"),
            Cell::from("Kind"),
            Cell::from("Application"),
            Cell::from("Location"),
        ])
    }
    .style(Style::default().fg(theme::MUTED));

    let widths = if compact {
        vec![
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Min(12),
        ]
    } else {
        vec![
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(17),
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Min(20),
        ]
    };

    frame.render_widget(
        Table::new(rows, widths)
            .header(header)
            .block(block("review candidates")),
        area,
    );
}

#[allow(clippy::too_many_lines)] // one candidate detail panel
fn render_candidate_details(frame: &mut Frame<'_>, area: Rect, app: &App) {
    if app.discovery().warnings_visible() {
        render_discovery_warnings(frame, area, app);
        return;
    }

    let Some(candidate) = app.discovery().selected_candidate() else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "select a candidate to see why it was suggested",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("details")),
            area,
        );
        return;
    };

    let mut lines: Vec<Line<'_>> = Vec::new();
    lines.push(Line::from(Span::styled(
        candidate.path().display().to_string(),
        Style::default()
            .fg(theme::TEXT)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(vec![
        Span::styled(
            format!(
                "{} / {}{}",
                candidate.category.as_str(),
                candidate.source.as_str(),
                candidate
                    .application
                    .map_or_else(String::new, |application| {
                        format!(" / app {}", application.as_str())
                    })
            ),
            Style::default().fg(theme::ACCENT),
        ),
        Span::raw("   "),
        Span::styled(
            format!(
                "risk {} / confidence {}",
                risk_label(candidate.risk),
                candidate.confidence.as_str()
            ),
            Style::default().fg(risk_color(candidate.risk)),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!(
                "On-disk size {} {}",
                format_bytes(candidate.primary_size()),
                candidate.size_basis()
            ),
            Style::default().fg(theme::TEXT),
        ),
        Span::styled(
            format!("   apparent {}", format_bytes(candidate.apparent_size)),
            Style::default().fg(theme::MUTED),
        ),
        Span::styled(
            if candidate.is_sparse() {
                "   sparse: apparent is far above allocated"
            } else {
                ""
            },
            Style::default().fg(theme::AMBER),
        ),
        Span::styled(
            format!(
                "   {} files / {} directories",
                candidate.file_count.unwrap_or(0),
                candidate.directory_count.unwrap_or(0)
            ),
            Style::default().fg(theme::MUTED),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        candidate.description.clone(),
        Style::default().fg(theme::MUTED),
    )));

    for evidence in candidate.evidence.iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", evidence.kind.as_str()),
                Style::default().fg(theme::ACCENT),
            ),
            Span::raw(evidence.detail.clone()),
        ]));
    }
    if candidate.contained_by.is_some() {
        lines.push(Line::from(Span::styled(
            "nested inside another candidate; sizes overlap",
            Style::default().fg(theme::MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("details"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_discovery_warnings(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let Some(report) = app.discovery().report() else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "no access problems yet",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("access problems")),
            area,
        );
        return;
    };

    if report.warnings.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "no access problems",
                Style::default().fg(theme::GREEN),
            ))
            .block(block("access problems")),
            area,
        );
        return;
    }

    let mut lines: Vec<Line<'_>> = Vec::new();
    for warning in report.warnings.iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("[{}] ", warning.kind.as_str()),
                Style::default().fg(theme::AMBER),
            ),
            Span::styled(
                warning.path.display().to_string(),
                Style::default().fg(theme::TEXT),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            warning.message.clone(),
            Style::default().fg(theme::MUTED),
        )));
    }
    if report.warnings_truncated() {
        lines.push(Line::from(Span::styled(
            "additional warnings were dropped by the retention cap",
            Style::default().fg(theme::MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("warnings"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn risk_label(risk: crate::core::candidate::CandidateRisk) -> &'static str {
    use crate::core::candidate::CandidateRisk;
    match risk {
        CandidateRisk::Low => "low",
        CandidateRisk::Review => "review",
        CandidateRisk::Protected => "protected",
    }
}

fn eligibility_label(eligibility: crate::core::candidate::CleanupEligibility) -> &'static str {
    use crate::core::candidate::CleanupEligibility;
    match eligibility {
        CleanupEligibility::PlanningEligible => "ready",
        CleanupEligibility::ReviewRequired => "needs review",
        CleanupEligibility::Protected => "protected",
    }
}

fn operation_state_label(state: crate::quarantine::OperationState) -> &'static str {
    use crate::quarantine::OperationState;
    match state {
        OperationState::Prepared => "moving",
        OperationState::Quarantined => "quarantined",
        OperationState::Restored => "restored",
        OperationState::Failed => "not moved",
        OperationState::RecoveryRequired => "needs attention",
    }
}

fn risk_color(risk: crate::core::candidate::CandidateRisk) -> ratatui::style::Color {
    use crate::core::candidate::CandidateRisk;
    match risk {
        CandidateRisk::Low => theme::GREEN,
        CandidateRisk::Review => theme::AMBER,
        CandidateRisk::Protected => theme::RED,
    }
}

fn render_review(frame: &mut Frame<'_>, app: &App, area: Rect) {
    if app.plan().plan().is_some()
        || app.plan().status().is_running()
        || app.plan().is_confirming()
        || app.plan().report().is_some()
        || app.plan().error().is_some()
    {
        render_plan(frame, app, area);
    } else {
        render_discovery(frame, app, area);
    }
}

fn render_plan(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (header, workflow, body, footer) = shell_layout(area);
    render_header(frame, header, app);
    render_workflow(frame, workflow, app);
    let height = body.height;
    let summary = 5.min(height);
    let details = height.saturating_sub(summary).min(8);
    let list = height.saturating_sub(summary + details);
    let chunks = Layout::vertical([
        Constraint::Length(summary),
        Constraint::Length(list),
        Constraint::Length(details),
    ])
    .split(body);
    render_plan_summary(frame, chunks[0], app);
    render_plan_candidates(frame, chunks[1], app);
    render_plan_details(frame, chunks[2], app);
    render_context_footer(frame, footer, app);
}

#[allow(clippy::too_many_lines)] // one summary panel, splitting hurts readability
fn render_plan_summary(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let plan = app.plan();
    let mut lines: Vec<Line<'_>> = Vec::with_capacity(4);

    if let Some(record) = plan.plan() {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} item(s) proposed", record.candidates.len()),
                Style::default().fg(theme::TEXT),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "estimated total file size {}",
                    format_bytes(crate::core::scan::primary_bytes(
                        record.estimated_apparent_bytes,
                        record.estimated_allocated_bytes,
                    ))
                ),
                Style::default().fg(theme::MUTED),
            ),
            Span::raw("   "),
            Span::styled(
                format!("plan {}", record.plan_id),
                Style::default().fg(theme::MUTED),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Quarantine location ", Style::default().fg(theme::MUTED)),
            Span::styled(
                plan.destination().to_owned(),
                Style::default().fg(theme::TEXT),
            ),
        ]));
        if !plan.is_confirming() && !plan.status().is_running() {
            lines.push(Line::from(Span::styled(
                "Approval moves these items to quarantine; nothing is permanently deleted and it can be restored.",
                Style::default().fg(theme::MUTED),
            )));
        }
    } else if plan.status().is_running() {
        lines.push(Line::from(Span::styled(
            "Preparing the plan and verifying the items…",
            Style::default().fg(theme::ACCENT),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Press p to prepare a plan from the reviewed candidates. Nothing moves yet.",
            Style::default().fg(theme::MUTED),
        )));
    }

    if plan.is_confirming() {
        let count = plan.plan().map_or(0, |record| record.candidates.len());
        let bytes = plan.plan().map_or(0, |record| {
            crate::core::scan::primary_bytes(
                record.estimated_apparent_bytes,
                record.estimated_allocated_bytes,
            )
        });
        lines.push(Line::from(Span::styled(
            format!(
                "CONFIRM: move {count} item(s), estimated {}. Review the list above. y = approve, n = cancel",
                format_bytes(bytes)
            ),
            Style::default()
                .bg(theme::AMBER)
                .fg(theme::BACKGROUND)
                .add_modifier(Modifier::BOLD),
        )));
    } else if plan.status().is_running() {
        lines.push(Line::from(Span::styled(
            "Moving approved items to quarantine…",
            Style::default().fg(theme::ACCENT),
        )));
    } else if let Some(report) = plan.report() {
        lines.push(Line::from(Span::styled(
            format!(
                "Moved {} item(s) to quarantine ({} still on disk); {} failed",
                report.quarantined(),
                format_bytes(crate::core::scan::primary_bytes(
                    report.quarantined_apparent_bytes,
                    report.quarantined_allocated_bytes,
                )),
                report.failed
            ),
            Style::default().fg(theme::GREEN),
        )));
    } else if let Some(error) = plan.error() {
        lines.push(Line::from(Span::styled(
            format!("Could not complete the action: {error}"),
            Style::default().fg(theme::RED),
        )));
    } else if let Some(record) = plan.plan() {
        lines.push(Line::from(Span::styled(
            format!(
                "{} item(s) excluded from the plan for safety",
                plan.excluded()
            )
            .to_string(),
            Style::default().fg(theme::MUTED),
        )));
        let _ = record;
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("plan review"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_plan_candidates(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let Some(record) = app.plan().plan() else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "no plan prepared yet",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("items in this plan")),
            area,
        );
        return;
    };
    if record.candidates.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "the plan has no items",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("items in this plan")),
            area,
        );
        return;
    }

    let visible = usize::from(area.height.saturating_sub(3)).max(1);
    let selected = app.plan().selected().min(record.candidates.len() - 1);
    let offset = selected.saturating_sub(visible - 1);

    let rows: Vec<Row<'_>> = record
        .candidates
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .map(|(index, candidate)| {
            let style = if index == selected {
                Style::default()
                    .bg(theme::BORDER)
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme::TEXT)
            };
            let cells = if area.width < 90 {
                vec![
                    Cell::from(format_bytes(candidate.primary_size())),
                    Cell::from(candidate.category.clone()),
                    Cell::from(candidate.path.clone()),
                ]
            } else {
                vec![
                    Cell::from(format_bytes(candidate.primary_size())),
                    Cell::from(candidate.category.clone()),
                    Cell::from(candidate.application.as_deref().unwrap_or("-")),
                    Cell::from(candidate.path.clone()),
                ]
            };
            Row::new(cells).style(style)
        })
        .collect();

    let compact = area.width < 90;
    let header = if compact {
        Row::new(vec![
            Cell::from("Total size"),
            Cell::from("Kind"),
            Cell::from("Location"),
        ])
    } else {
        Row::new(vec![
            Cell::from("Total size"),
            Cell::from("Kind"),
            Cell::from("Application"),
            Cell::from("Location"),
        ])
    }
    .style(Style::default().fg(theme::MUTED));
    let widths = if compact {
        vec![
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Min(12),
        ]
    } else {
        vec![
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Min(20),
        ]
    };

    frame.render_widget(
        Table::new(rows, widths)
            .header(header)
            .block(block("items in this plan")),
        area,
    );
}

fn render_plan_details(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let selected = app
        .plan()
        .plan()
        .and_then(|record| record.candidates.get(app.plan().selected()));

    let Some(candidate) = selected else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Quarantine is the only cleanup action. Items stay on disk and can be restored.",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("details")),
            area,
        );
        return;
    };

    let lines = vec![
        Line::from(Span::styled(
            candidate.path.clone(),
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(
                format!(
                    "{}{} / {}",
                    candidate.category,
                    candidate
                        .application
                        .as_deref()
                        .map_or_else(String::new, |application| {
                            format!(" / app {application}")
                        }),
                    candidate.candidate_id
                ),
                Style::default().fg(theme::ACCENT),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "On-disk size {} (apparent {})",
                    format_bytes(candidate.primary_size()),
                    format_bytes(candidate.apparent_size)
                ),
                Style::default().fg(theme::MUTED),
            ),
        ]),
        Line::from(Span::styled(
            "Safety check: before moving anything, CleanForge verifies the item is still the one you reviewed.",
            Style::default().fg(theme::MUTED),
        )),
    ];

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("details"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_quarantine(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (header, workflow, body, footer) = shell_layout(area);
    render_header(frame, header, app);
    render_workflow(frame, workflow, app);
    let height = body.height;
    let summary = 4.min(height);
    let details = height.saturating_sub(summary).min(9);
    let list = height.saturating_sub(summary + details);
    let chunks = Layout::vertical([
        Constraint::Length(summary),
        Constraint::Length(list),
        Constraint::Length(details),
    ])
    .split(body);
    render_quarantine_summary(frame, chunks[0], app);
    render_quarantine_list(frame, chunks[1], app);
    render_quarantine_details(frame, chunks[2], app);
    render_context_footer(frame, footer, app);
}

fn render_quarantine_summary(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let state = app.quarantine();
    let quarantined = state
        .operations()
        .iter()
        .filter(|operation| operation.state == crate::quarantine::OperationState::Quarantined)
        .count();
    let restored = state
        .operations()
        .iter()
        .filter(|operation| operation.state == crate::quarantine::OperationState::Restored)
        .count();
    let needs_attention = state
        .operations()
        .iter()
        .filter(|operation| {
            matches!(
                operation.state,
                crate::quarantine::OperationState::Prepared
                    | crate::quarantine::OperationState::RecoveryRequired
            )
        })
        .count();

    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("{} item(s)", state.operations().len()),
            Style::default().fg(theme::TEXT),
        ),
        Span::raw("   "),
        Span::styled(
            format!("{quarantined} quarantined / {restored} restored"),
            Style::default().fg(theme::MUTED),
        ),
        Span::raw("   "),
        Span::styled(
            format!("{needs_attention} need attention"),
            Style::default().fg(if needs_attention > 0 {
                theme::AMBER
            } else {
                theme::MUTED
            }),
        ),
    ])];

    if state.is_confirming_restore() {
        if let Some(operation) = state.selected_operation() {
            lines.push(Line::from(Span::styled(
                format!(
                    "CONFIRM RESTORE: move {} back to {}?  y = restore, n = cancel",
                    operation.operation_id,
                    operation.original_path.display()
                ),
                Style::default()
                    .bg(theme::AMBER)
                    .fg(theme::BACKGROUND)
                    .add_modifier(Modifier::BOLD),
            )));
        }
    } else if state.is_restoring() {
        lines.push(Line::from(Span::styled(
            "Restoring in the background…",
            Style::default().fg(theme::ACCENT),
        )));
    } else if state.is_recovering() {
        lines.push(Line::from(Span::styled(
            "Checking recovery state in the background…",
            Style::default().fg(theme::ACCENT),
        )));
    } else if let Some(outcome) = state.last_restore() {
        lines.push(Line::from(Span::styled(
            format!(
                "Restored {} to {}",
                outcome.operation_id,
                outcome.restored_path.display()
            ),
            Style::default().fg(theme::GREEN),
        )));
    } else if let Some(error) = state.error() {
        lines.push(Line::from(Span::styled(
            format!("Could not complete the action: {error}"),
            Style::default().fg(theme::RED),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Quarantined items stay on disk and are not permanent deletion. Press ? for help.",
            Style::default().fg(theme::MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("quarantine manager"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

#[allow(clippy::too_many_lines)] // one bounded table and detail panel
fn render_quarantine_list(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let operations = app.quarantine().operations();
    if operations.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Nothing is quarantined yet.",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("quarantined items")),
            area,
        );
        return;
    }

    let visible = usize::from(area.height.saturating_sub(3)).max(1);
    let selected = app.quarantine().selected().min(operations.len() - 1);
    let offset = selected.saturating_sub(visible - 1);

    let rows: Vec<Row<'_>> = operations
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .map(|(index, operation)| {
            let color = match operation.state {
                crate::quarantine::OperationState::Quarantined => theme::GREEN,
                crate::quarantine::OperationState::Restored => theme::MUTED,
                crate::quarantine::OperationState::RecoveryRequired
                | crate::quarantine::OperationState::Prepared => theme::AMBER,
                crate::quarantine::OperationState::Failed => theme::RED,
            };
            let style = if index == selected {
                Style::default()
                    .bg(theme::BORDER)
                    .fg(theme::TEXT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme::TEXT)
            };
            let cells = if area.width < 90 {
                vec![
                    Cell::from(Span::styled(
                        operation_state_label(operation.state),
                        Style::default().fg(color),
                    )),
                    Cell::from(format_bytes(crate::core::scan::primary_bytes(
                        operation.actual_bytes.unwrap_or(operation.expected_bytes),
                        operation.actual_allocated_bytes,
                    ))),
                    Cell::from(operation.original_path.display().to_string()),
                ]
            } else {
                vec![
                    Cell::from(operation.operation_id.clone()),
                    Cell::from(Span::styled(
                        operation_state_label(operation.state),
                        Style::default().fg(color),
                    )),
                    Cell::from(format_bytes(crate::core::scan::primary_bytes(
                        operation.actual_bytes.unwrap_or(operation.expected_bytes),
                        operation.actual_allocated_bytes,
                    ))),
                    Cell::from(operation.original_path.display().to_string()),
                ]
            };
            Row::new(cells).style(style)
        })
        .collect();

    let compact = area.width < 90;
    let header = if compact {
        Row::new(vec![
            Cell::from("Status"),
            Cell::from("Total size"),
            Cell::from("Original location"),
        ])
    } else {
        Row::new(vec![
            Cell::from("Item"),
            Cell::from("Status"),
            Cell::from("Total size"),
            Cell::from("Original location"),
        ])
    }
    .style(Style::default().fg(theme::MUTED));
    let widths = if compact {
        vec![
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Min(12),
        ]
    } else {
        vec![
            Constraint::Length(22),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Min(20),
        ]
    };

    frame.render_widget(
        Table::new(rows, widths)
            .header(header)
            .block(block("quarantined items")),
        area,
    );
}

fn render_quarantine_details(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let Some(operation) = app.quarantine().selected_operation() else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "select a quarantined item to see its details",
                Style::default().fg(theme::MUTED),
            ))
            .block(block("details")),
            area,
        );
        return;
    };

    let mut lines = vec![
        Line::from(Span::styled(
            operation.original_path.display().to_string(),
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(
                format!(
                    "{} / {}",
                    operation.operation_id,
                    operation_state_label(operation.state)
                ),
                Style::default().fg(theme::ACCENT),
            ),
            Span::raw("   "),
            Span::styled(
                format!(
                    "On-disk size {} (apparent {})",
                    format_bytes(crate::core::scan::primary_bytes(
                        operation.actual_bytes.unwrap_or(operation.expected_bytes),
                        operation.actual_allocated_bytes,
                    )),
                    format_bytes(operation.actual_bytes.unwrap_or(operation.expected_bytes))
                ),
                Style::default().fg(theme::MUTED),
            ),
        ]),
        Line::from(Span::styled(
            format!("quarantine location {}", operation.payload_path.display()),
            Style::default().fg(theme::MUTED),
        )),
    ];
    if let Some(message) = &operation.message {
        lines.push(Line::from(Span::styled(
            format!("note: {message}"),
            Style::default().fg(theme::AMBER),
        )));
    }
    if app.quarantine().details_visible() {
        lines.push(Line::from(Span::styled(
            format!(
                "{} files / {} directories · created {}",
                operation.actual_files.unwrap_or(0),
                operation.actual_directories.unwrap_or(0),
                crate::time::format_rfc3339_millis(operation.created_at_unix_ms)
            ),
            Style::default().fg(theme::MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block("details"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_sqlite(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let height = area.height;
    let header = 3.min(height);
    let footer = u16::from(height > header);
    let body = height.saturating_sub(header + footer);

    let chunks = Layout::vertical([
        Constraint::Length(header),
        Constraint::Length(body),
        Constraint::Length(footer),
    ])
    .split(area);

    render_header(frame, chunks[0], app);

    let state = app.sqlite();
    let mut lines: Vec<Line<'static>> = Vec::new();
    match state.database() {
        Some(database) => lines.push(Line::from(vec![
            Span::styled("database  ", Style::default().fg(theme::MUTED)),
            Span::raw(database.display().to_string()),
        ])),
        None => lines.push(Line::from(Span::styled(
            "OpenCode database not found",
            Style::default().fg(theme::AMBER),
        ))),
    }
    if state.is_running() {
        lines.push(Line::from(Span::styled(
            "inspecting (read-only) ...",
            Style::default().fg(theme::ACCENT),
        )));
    }
    if let Some(error) = state.error() {
        lines.push(Line::from(Span::styled(
            error.to_owned(),
            Style::default().fg(theme::RED),
        )));
    }
    if !state.report().is_empty() || !state.status().is_empty() {
        lines.push(Line::from(""));
    }
    let mut body_lines: Vec<Line<'static>> = state
        .report()
        .iter()
        .map(|line| Line::from(line.clone()))
        .collect();
    if !state.status().is_empty() {
        body_lines.push(Line::from(""));
        body_lines.push(Line::from(Span::styled(
            "recorded SQLite operations",
            Style::default().fg(theme::ACCENT),
        )));
        body_lines.extend(state.status().iter().map(|line| Line::from(line.clone())));
    }
    lines.extend(body_lines);

    let paragraph = Paragraph::new(lines)
        .block(block("SQLite (read-only)"))
        .wrap(Wrap { trim: false })
        .scroll((u16::try_from(state.scroll()).unwrap_or(u16::MAX), 0));
    frame.render_widget(paragraph, chunks[1]);

    render_context_footer(frame, chunks[2], app);
}

fn render_hints(frame: &mut Frame<'_>, area: Rect, hints: &[(&str, &str)]) {
    let mut spans = Vec::with_capacity(hints.len() * 2);
    for (index, (key, action)) in hints.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("   "));
        }
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default().bg(theme::PANEL).fg(theme::ACCENT),
        ));
        spans.push(Span::styled(
            format!(" {action}"),
            Style::default().fg(theme::MUTED),
        ));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn counter(label: &'static str, value: u64) -> Span<'static> {
    Span::styled(
        format!("{label} {value}"),
        Style::default().fg(theme::MUTED),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::render;
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::core::scan::{
        CancellationToken, DirectorySummary, ScanRequest, ScanSummary, ScanWarning, ScanWarningKind,
    };
    use crate::discovery::{DiscoveryReport, DiscoveryRequest, DiscoveryStats, DiscoverySummary};
    use crate::plan::{PlanCandidate, PlanRecord, SourceIdentity};
    use crate::platform::VolumeInfo;
    use crate::quarantine::manifest::{OperationRecord, OperationState, SourceKind};
    use crate::quarantine::{RecoveryReport, RestoreOutcome};
    use crate::report::ScanReport;
    use crate::tui::app::{App, ScanService, ScanSession};
    use crate::tui::cleanup::{
        CleanupService, CleanupSession, PlanOutcome, PlanState, QuarantineState,
    };
    use crate::tui::discovery::{DiscoveryService, DiscoverySession, DiscoveryState};
    use crate::tui::progress::ScanProgress;

    /// Service that completes a canned scan on start, so the renderer can be
    /// exercised with a populated result without touching the filesystem.
    #[derive(Debug)]
    struct ImmediateService {
        report: ScanReport,
    }

    impl ScanService for ImmediateService {
        fn start(&self, _request: ScanRequest) -> Result<ScanSession, String> {
            let progress = Arc::new(ScanProgress::default());
            let cancellation = CancellationToken::new();
            let (sender, outcome) = mpsc::channel();
            sender
                .send(Ok(self.report.clone()))
                .map_err(|error| error.to_string())?;
            Ok(ScanSession {
                progress,
                cancellation,
                outcome,
            })
        }
    }

    fn volume() -> VolumeInfo {
        VolumeInfo {
            root: std::path::PathBuf::from("/"),
            name: Some("/dev/nvme0n1p2".to_owned()),
            fs_type: Some("ext4".to_owned()),
            total_bytes: 500 * 1024 * 1024 * 1024,
            free_bytes: 200 * 1024 * 1024 * 1024,
            available_bytes: 190 * 1024 * 1024 * 1024,
            used_bytes: 300 * 1024 * 1024 * 1024,
            read_only: false,
            removable: None,
        }
    }

    fn summary() -> ScanSummary {
        let mut summary = ScanSummary::empty(&ScanRequest::new(std::env::temp_dir()));
        summary.files = 42;
        summary.apparent_bytes = 2_048;
        summary.allocated_bytes = Some(2_048);
        summary.top_directories = vec![
            DirectorySummary {
                path: std::path::PathBuf::from("/home/dev/project/node_modules"),
                depth: 2,
                apparent_bytes: 1_536,
                allocated_bytes: Some(1_536),
                files: 40,
                directories: 3,
            },
            DirectorySummary {
                path: std::path::PathBuf::from("/home/dev/.cache"),
                depth: 1,
                apparent_bytes: 512,
                allocated_bytes: Some(512),
                files: 2,
                directories: 0,
            },
        ];
        summary
    }

    /// Service that completes a canned discovery on start.
    #[derive(Debug)]
    struct ImmediateDiscovery {
        report: DiscoveryReport,
    }

    impl DiscoveryService for ImmediateDiscovery {
        fn start(&self, _request: DiscoveryRequest) -> Result<DiscoverySession, String> {
            let progress = Arc::new(ScanProgress::default());
            let cancellation = CancellationToken::new();
            let (sender, outcome) = mpsc::channel();
            sender
                .send(Ok(self.report.clone()))
                .map_err(|error| error.to_string())?;
            Ok(DiscoverySession {
                progress,
                cancellation,
                outcome,
            })
        }
    }

    fn discovery_candidate(path: &str, category: CandidateCategory, size: u64) -> Candidate {
        Candidate::build(CandidateDraft {
            path: std::path::PathBuf::from(path),
            category,
            source: CandidateSource::NodeArtifacts,
            apparent_size: size,
            allocated_size: Some(size),
            file_count: Some(10),
            directory_count: Some(2),
            description: "Installed Node.js dependencies".to_owned(),
            evidence: vec![
                Evidence::new(EvidenceKind::Name, "directory named node_modules"),
                Evidence::new(EvidenceKind::ProjectContext, "parent contains package.json"),
            ],
            risk: if path.contains("/project/") {
                CandidateRisk::Low
            } else {
                CandidateRisk::Review
            },
            confidence: CandidateConfidence::High,
            eligibility: if path.contains("/project/") {
                CleanupEligibility::PlanningEligible
            } else {
                CleanupEligibility::ReviewRequired
            },
        })
        .expect("candidate")
    }

    fn discovery_report() -> DiscoveryReport {
        DiscoveryReport {
            root: std::path::PathBuf::from("/home/dev"),
            candidates: vec![
                discovery_candidate(
                    "/home/dev/project/node_modules",
                    CandidateCategory::NodeModules,
                    4096,
                ),
                discovery_candidate(
                    "/home/dev/other/node_modules",
                    CandidateCategory::NodeModules,
                    1024,
                ),
            ],
            warnings: Vec::new(),
            summary: DiscoverySummary {
                candidates: 2,
                planning_eligible: 1,
                review_required: 1,
                unique_apparent_bytes: 5120,
                unique_allocated_bytes: Some(5120),
                eligible_apparent_bytes: 4096,
                eligible_allocated_bytes: Some(4096),
                ..DiscoverySummary::default()
            },
            stats: DiscoveryStats {
                files_scanned: 42,
                directories_scanned: 5,
                scans: 1,
                ..DiscoveryStats::default()
            },
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    /// Cleanup service with a canned plan and one quarantined operation.
    #[derive(Debug)]
    struct ImmediateCleanup;

    impl CleanupService for ImmediateCleanup {
        fn build(
            &self,
            discovery: &DiscoveryReport,
            selected: Option<&[String]>,
        ) -> Result<PlanOutcome, String> {
            let wanted: std::collections::HashSet<&str> = selected
                .map(|ids| ids.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let candidates: Vec<PlanCandidate> = discovery
                .candidates
                .iter()
                .filter(|candidate| {
                    candidate.eligibility == CleanupEligibility::PlanningEligible
                        && (wanted.is_empty() || wanted.contains(candidate.id.as_str()))
                })
                .map(|candidate| PlanCandidate {
                    candidate_id: candidate.id.as_str().to_owned(),
                    path: candidate.path().display().to_string(),
                    category: candidate.category.as_str().to_owned(),
                    application: candidate.application.map(|app| app.as_str().to_owned()),
                    apparent_size: candidate.apparent_size,
                    allocated_size: candidate.allocated_size,
                    shared_apparent_size: 0,
                    shared_allocated_size: Some(0),
                    identity: SourceIdentity {
                        device: 1,
                        inode: 2,
                        kind: SourceKind::Directory,
                        file_size: None,
                        modified_secs: 0,
                        modified_nanos: 0,
                    },
                    fingerprint: None,
                })
                .collect();
            let estimated_apparent = candidates.iter().fold(0_u64, |total, candidate| {
                total.saturating_add(candidate.apparent_size)
            });
            let estimated_allocated = candidates.iter().try_fold(0_u64, |total, candidate| {
                candidate
                    .allocated_size
                    .and_then(|size| total.checked_add(size))
            });
            let plan = if candidates.is_empty() {
                None
            } else {
                Some(PlanRecord {
                    plan_id: "plan-ui".to_owned(),
                    created_at_unix_ms: 1,
                    expires_at_unix_ms: u64::MAX,
                    root: discovery.root.display().to_string(),
                    candidates,
                    estimated_apparent_bytes: estimated_apparent,
                    estimated_allocated_bytes: estimated_allocated,
                    warnings: Vec::new(),
                    executed_at_unix_ms: None,
                })
            };
            Ok(PlanOutcome {
                plan,
                excluded: discovery
                    .candidates
                    .iter()
                    .filter(|candidate| {
                        candidate.eligibility != CleanupEligibility::PlanningEligible
                    })
                    .count(),
                unknown: 0,
                destination: "/data/holding/payloads".to_owned(),
            })
        }

        fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
            let (sender, outcome) = mpsc::channel();
            let mut operations: Vec<crate::executor::OperationOutcome> = plan
                .candidates
                .iter()
                .map(|candidate| crate::executor::OperationOutcome {
                    candidate_id: candidate.candidate_id.clone(),
                    path: std::path::PathBuf::from(&candidate.path),
                    status: crate::executor::OperationStatus::Quarantined {
                        operation_id: format!("op-{}", candidate.candidate_id),
                        apparent_bytes: Some(candidate.apparent_size),
                        allocated_bytes: candidate.allocated_size,
                        expected_bytes: candidate.apparent_size,
                    },
                })
                .collect();
            operations.push(crate::executor::OperationOutcome {
                candidate_id: "cf-attention".to_owned(),
                path: std::path::PathBuf::from("/home/dev/needs-a-look"),
                status: crate::executor::OperationStatus::Skipped {
                    reason: "directory contents changed".to_owned(),
                },
            });
            let report = crate::executor::ExecutionReport {
                plan_id: plan.plan_id.clone(),
                operations,
                quarantined_apparent_bytes: plan.estimated_apparent_bytes,
                quarantined_allocated_bytes: plan.estimated_allocated_bytes,
                failed: 0,
                started_unix_ms: 0,
                finished_unix_ms: 1,
                duration_ms: 1,
            };
            let _sent = sender.send(Ok(super::super::cleanup::ExecutionOutcome {
                report,
                free_before: Some(1_000_000),
                free_after: Some(1_500_000),
            }));
            Ok(CleanupSession {
                outcome,
                cancellation: crate::core::scan::CancellationToken::new(),
            })
        }

        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(vec![OperationRecord {
                operation_id: "op-ui".to_owned(),
                candidate_id: "cf-1".to_owned(),
                plan_id: Some("plan-ui".to_owned()),
                plan_root: None,
                original_path: std::path::PathBuf::from("/home/dev/.npm"),
                payload_path: std::path::PathBuf::from("/data/quarantine/payloads/op-ui/item"),
                device: 1,
                inode: 2,
                source_kind: SourceKind::Directory,
                expected_bytes: 2048,
                actual_bytes: Some(2048),
                actual_allocated_bytes: None,
                actual_files: Some(10),
                actual_directories: Some(2),
                created_at_unix_ms: 1,
                updated_at_unix_ms: 1,
                recovery_from: None,
                state: OperationState::Quarantined,
                message: None,
            }])
        }

        fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
            Ok(RestoreOutcome {
                operation_id: operation_id.to_owned(),
                restored_path: std::path::PathBuf::from("/home/dev/.npm"),
                apparent_bytes: Some(2048),
                allocated_bytes: None,
            })
        }

        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
            })
        }
    }

    fn home_with_discovery() -> App {
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(discovery_state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app
    }

    fn grouped_candidate(
        path: &str,
        category: CandidateCategory,
        source: CandidateSource,
        size: u64,
        eligibility: CleanupEligibility,
    ) -> Candidate {
        Candidate::build(CandidateDraft {
            path: std::path::PathBuf::from(path),
            category,
            source,
            apparent_size: size,
            allocated_size: Some(size),
            file_count: Some(1),
            directory_count: Some(0),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, "fixture")],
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

    fn grouped_report() -> DiscoveryReport {
        DiscoveryReport {
            root: std::path::PathBuf::from("/home/dev"),
            candidates: vec![
                grouped_candidate(
                    "/home/dev/.npm",
                    CandidateCategory::NpmCache,
                    CandidateSource::NpmCache,
                    1_000,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/.cache/pip",
                    CandidateCategory::PipCache,
                    CandidateSource::PipCache,
                    2_000,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/project/node_modules",
                    CandidateCategory::NodeModules,
                    CandidateSource::NodeArtifacts,
                    3_000,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/other/node_modules",
                    CandidateCategory::NodeModules,
                    CandidateSource::NodeArtifacts,
                    500,
                    CleanupEligibility::ReviewRequired,
                ),
            ],
            warnings: Vec::new(),
            summary: DiscoverySummary {
                candidates: 4,
                planning_eligible: 3,
                review_required: 1,
                unique_apparent_bytes: 6_500,
                unique_allocated_bytes: Some(6_500),
                eligible_apparent_bytes: 6_000,
                eligible_allocated_bytes: Some(6_000),
                ..DiscoverySummary::default()
            },
            stats: DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    fn grouped_app() -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: grouped_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app
    }

    fn table_report() -> DiscoveryReport {
        DiscoveryReport {
            root: std::path::PathBuf::from("/home/dev"),
            candidates: vec![
                grouped_candidate(
                    "/home/dev/.npm",
                    CandidateCategory::NpmCache,
                    CandidateSource::NpmCache,
                    5_000_000,
                    CleanupEligibility::ReviewRequired,
                ),
                grouped_candidate(
                    "/home/dev/venv",
                    CandidateCategory::PythonVenv,
                    CandidateSource::PythonArtifacts,
                    0,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/project/node_modules",
                    CandidateCategory::NodeModules,
                    CandidateSource::NodeArtifacts,
                    12_300_000,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/other/node_modules",
                    CandidateCategory::NodeModules,
                    CandidateSource::NodeArtifacts,
                    10_200_000_000,
                    CleanupEligibility::ReviewRequired,
                ),
                grouped_candidate(
                    "/home/dev/third/node_modules",
                    CandidateCategory::NodeModules,
                    CandidateSource::NodeArtifacts,
                    31_400_000_000,
                    CleanupEligibility::Protected,
                ),
                grouped_candidate(
                    "/home/dev/.local/share/opencode",
                    CandidateCategory::OpenCodeData,
                    CandidateSource::OpenCode,
                    3_000_000,
                    CleanupEligibility::Protected,
                ),
                grouped_candidate(
                    "/home/dev/.claude/cache",
                    CandidateCategory::ClaudeCodeCache,
                    CandidateSource::ClaudeCode,
                    1_000_000,
                    CleanupEligibility::ReviewRequired,
                ),
                grouped_candidate(
                    "/home/dev/tmp/a",
                    CandidateCategory::Temp,
                    CandidateSource::TempDirectories,
                    1_000,
                    CleanupEligibility::PlanningEligible,
                ),
                grouped_candidate(
                    "/home/dev/tmp/b",
                    CandidateCategory::Temp,
                    CandidateSource::TempDirectories,
                    2_000_000,
                    CleanupEligibility::ReviewRequired,
                ),
                grouped_candidate(
                    "/home/dev/tmp/c",
                    CandidateCategory::Temp,
                    CandidateSource::TempDirectories,
                    3_000_000,
                    CleanupEligibility::ReviewRequired,
                ),
            ],
            warnings: Vec::new(),
            summary: DiscoverySummary::default(),
            stats: DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    fn table_app() -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: table_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app
    }

    fn table_summary_app() -> App {
        let mut app = table_app();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app
    }

    fn zero_app() -> App {
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: review_only_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(discovery_state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app
    }

    fn review_only_report() -> DiscoveryReport {
        let mut report = discovery_report();
        report
            .candidates
            .retain(|candidate| candidate.eligibility == CleanupEligibility::ReviewRequired);
        report.candidates.push(grouped_candidate(
            "/home/dev/.docker/desktop/vms/0/data/Docker.raw",
            CandidateCategory::Cache,
            CandidateSource::UserCache,
            2_000,
            CleanupEligibility::Protected,
        ));
        report.summary.planning_eligible = 0;
        report.summary.review_required = 1;
        report.summary.protected = 1;
        report.summary.eligible_apparent_bytes = 0;
        report.summary.eligible_allocated_bytes = Some(0);
        report.summary.unique_apparent_bytes = 3_024;
        report.summary.unique_allocated_bytes = Some(3_024);
        report
    }

    fn cleanup_app() -> App {
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let plan = PlanState::new(Arc::clone(&cleanup));
        let quarantine = QuarantineState::new(cleanup);

        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(discovery_state)
        .with_cleanup(plan, quarantine);

        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.quarantine_mut().refresh();
        app
    }

    fn discovery_app() -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(state);
        app.discovery_mut().start();
        app.poll();
        app.toggle_view();
        app.toggle_view();
        app
    }

    fn idle_app() -> App {
        App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
    }

    fn app_with_result() -> App {
        let mut app = idle_app();
        app.start_scan();
        app.poll();
        app
    }

    fn app_with_summary(summary: ScanSummary) -> App {
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary,
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        );
        app.start_scan();
        app.poll();
        app
    }

    fn scanning_app() -> App {
        let mut app = idle_app();
        app.start_scan();
        app
    }

    fn empty_results_app() -> App {
        let mut summary = ScanSummary::empty(&ScanRequest::new(std::env::temp_dir()));
        summary.files = 0;
        summary.directories = 1;
        summary.apparent_bytes = 0;
        app_with_summary(summary)
    }

    fn error_results_app() -> App {
        let mut summary = summary();
        summary.errors = 3;
        summary.warnings = vec![
            ScanWarning {
                path: std::path::PathBuf::from("/home/dev/locked"),
                kind: ScanWarningKind::PermissionDenied,
                message: "permission denied while reading the directory".to_owned(),
            },
            ScanWarning {
                path: std::path::PathBuf::from("/home/dev/vanished"),
                kind: ScanWarningKind::NotFound,
                message: "entry disappeared during the scan".to_owned(),
            },
        ];
        app_with_summary(summary)
    }

    #[derive(Debug)]
    struct RecoveryOnlyCleanup;

    impl CleanupService for RecoveryOnlyCleanup {
        fn build(
            &self,
            _discovery: &DiscoveryReport,
            _selected: Option<&[String]>,
        ) -> Result<PlanOutcome, String> {
            Err("not available".to_owned())
        }
        fn execute(&self, _plan: &PlanRecord) -> Result<CleanupSession, String> {
            Err("not available".to_owned())
        }
        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(vec![OperationRecord {
                operation_id: "op-recovery".to_owned(),
                candidate_id: "cf-recovery".to_owned(),
                plan_id: None,
                plan_root: Some("/home/dev".to_owned()),
                original_path: std::path::PathBuf::from("/home/dev/.npm"),
                payload_path: std::path::PathBuf::from(
                    "/data/quarantine/payloads/op-recovery/item",
                ),
                device: 1,
                inode: 2,
                source_kind: SourceKind::Directory,
                expected_bytes: 2048,
                actual_bytes: None,
                actual_allocated_bytes: None,
                actual_files: None,
                actual_directories: None,
                created_at_unix_ms: 1,
                updated_at_unix_ms: 1,
                state: OperationState::RecoveryRequired,
                message: Some("both the payload and the original path exist".to_owned()),
                recovery_from: Some(OperationState::Quarantined),
            }])
        }
        fn restore(&self, _operation_id: &str) -> Result<RestoreOutcome, String> {
            Err("not available".to_owned())
        }
        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
            })
        }
    }

    fn recovery_app() -> App {
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_cleanup(
            PlanState::unavailable(),
            QuarantineState::new(Arc::new(RecoveryOnlyCleanup)),
        );
        app.quarantine_mut().refresh();
        for _ in 0..3 {
            app.toggle_view();
        }
        app
    }

    fn key(code: crossterm::event::KeyCode) -> crossterm::event::KeyEvent {
        crossterm::event::KeyEvent::new(code, crossterm::event::KeyModifiers::NONE)
    }

    fn draw(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render(frame, app))
            .expect("draw should succeed");

        let buffer = terminal.backend().buffer();
        buffer
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect::<String>()
    }

    #[test]
    fn dashboard_renders_titles_and_volumes() {
        let text = draw(&idle_app(), 110, 32);
        assert!(
            text.contains("READY TO CHECK"),
            "missing home state: {text}"
        );
        assert!(
            text.contains("Check my disk"),
            "missing primary action: {text}"
        );
        assert!(text.contains("Your disk:"), "missing disk usage: {text}");
        assert!(text.contains("Nothing changes"), "{text}");
    }

    #[test]
    fn dashboard_renders_results_and_selection() {
        let app = app_with_result();
        let text = draw(&app, 110, 32);
        assert!(text.contains("1.5 KiB"), "expected formatted size: {text}");
        assert!(text.contains("node_modules"));
        assert!(text.contains(".cache"));
        assert!(text.contains("42"));
        assert!(text.contains("complete"));
    }

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn sqlite_view_renders_read_only_state() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = idle_app().with_sqlite(crate::tui::sqlite::SqliteState::empty());
        app.enter_advanced();
        for _ in 0..4 {
            app.on_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        }
        assert_eq!(app.view(), crate::tui::app::View::Sqlite);
        app.poll();
        let text = draw(&app, 110, 32);
        assert!(text.contains("SQLite"), "missing SQLite view: {text}");
        assert!(
            text.contains("read-only"),
            "missing read-only label: {text}"
        );
    }

    #[test]
    fn narrow_terminal_still_renders() {
        let text = draw(&idle_app(), 40, 12);
        assert!(text.contains("CLEANFORGE"), "{text}");
        assert!(text.contains("Check my disk"), "{text}");
    }

    #[test]
    fn discovery_view_renders_candidates_and_details() {
        let app = discovery_app();
        assert_eq!(app.view(), crate::tui::app::View::Discovery);

        let text = draw(&app, 120, 36);
        assert!(text.contains("find cleanup candidates"), "{text}");
        assert!(text.contains("review candidates"));
        assert!(text.contains("details"));
        assert!(text.contains("node_modules"));
        assert!(text.contains("needs review"));
        assert!(text.contains("app nodejs"), "{text}");
        assert!(text.contains("estimated total file size"));
    }

    #[test]
    fn plan_view_renders_candidates_and_confirmation() {
        let mut app = cleanup_app();
        app.toggle_view(); // Results
        app.toggle_view(); // Review / Plan
        assert_eq!(app.view(), crate::tui::app::View::Discovery);

        let text = draw(&app, 120, 40);
        assert!(text.contains("plan review"), "{text}");
        assert!(text.contains("Quarantine location"));
        assert!(text.contains("project/node_modules"));
        assert!(text.contains("app nodejs"), "{text}");
        assert!(!text.contains("CONFIRM"));

        app.plan_mut().request_execution();
        let text = draw(&app, 120, 40);
        assert!(text.contains("CONFIRM"), "{text}");
        assert!(text.contains("y = approve"));
    }

    #[test]
    fn home_shows_estimated_safe_amount_and_grouped_summary() {
        let mut app = home_with_discovery();
        assert_eq!(app.view(), crate::tui::app::View::Overview);
        let text = draw(&app, 100, 30);
        assert!(text.contains("ESTIMATED SAFE CLEANUP"), "{text}");
        assert!(text.contains("4.1 kB"), "{text}");
        assert!(text.contains("Node.js builds"), "{text}");
        assert!(text.contains("Review safe cleanup"), "{text}");
        assert!(!text.contains("/home/dev"), "paths must stay out: {text}");

        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
    }

    #[test]
    fn summary_excludes_review_bytes_and_explains_them() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 100, 30);
        assert!(text.contains("CLEANUP SUMMARY"), "{text}");
        assert!(text.contains("4.1 kB"), "{text}");
        assert!(text.contains("needs your decision"), "{text}");
        assert!(text.contains("Node.js builds"), "{text}");
        assert!(text.contains("[ ENTER ] Clean safe files"), "{text}");
    }

    #[test]
    fn zero_eligible_summary_uses_a_plain_empty_state() {
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: review_only_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(discovery_state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 100, 30);
        assert!(text.contains("NOTHING SAFE TO CLEAN"), "{text}");
        assert!(text.contains("Check again"), "{text}");
    }

    #[test]
    fn guided_confirmation_appears_after_async_build() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..100 {
            app.poll();
            if app.plan().is_confirming() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(app.plan().is_confirming(), "confirmation did not appear");
    }

    #[test]
    fn confirmation_shows_the_actual_approved_scope() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 100, 30);
        assert!(text.contains("CLEAN 1 ITEM(S)?"), "{text}");
        assert!(text.contains("4.1 kB (on disk)"), "{text}");
        assert!(text.contains("Includes: Node.js builds"), "{text}");
        assert!(text.contains("[ Y ] Yes"), "{text}");
        assert!(text.contains("can be put back"), "{text}");
    }

    #[test]
    fn result_reports_measured_recovered_and_quarantine_labels() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.plan_mut().approve();
        app.poll();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        let text = draw(&app, 100, 30);
        assert!(!text.contains("recovered"), "{text}");
        assert!(!text.contains("SPACE FREED"), "{text}");
        assert!(
            text.contains("Moved 1 item(s) (4.1 kB) to the holding area."),
            "{text}"
        );
        assert!(text.contains("Disk space is not freed yet."), "{text}");
        assert!(text.contains("Estimated cleanup size"), "{text}");
        assert!(text.contains("not freed space"), "{text}");
        assert!(text.contains("1 item(s) need a look"), "{text}");
        assert!(text.contains("put items back"), "{text}");
    }

    #[test]
    fn details_open_the_technical_view_and_return() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert_eq!(app.view(), crate::tui::app::View::Discovery);
        app.on_key(key(crossterm::event::KeyCode::Esc));
        assert_eq!(app.view(), crate::tui::app::View::Overview);

        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert_eq!(app.view(), crate::tui::app::View::Discovery);
        app.on_key(key(crossterm::event::KeyCode::Esc));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
    }

    #[test]
    fn result_restore_opens_the_quarantine_view() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.plan_mut().approve();
        app.poll();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        assert_eq!(app.view(), crate::tui::app::View::Holding);
        app.on_key(key(crossterm::event::KeyCode::Esc));
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
    }

    #[test]
    fn summary_and_result_render_at_narrow_sizes() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 40, 12);
        assert!(text.contains("CLEANUP SUMMARY"), "{text}");

        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.plan_mut().approve();
        app.poll();
        let text = draw(&app, 40, 12);
        assert!(
            text.contains("CLEANUP") || text.contains("RECOVERED"),
            "{text}"
        );
    }

    #[test]
    fn summary_confirmation_and_result_share_the_same_scope() {
        let mut app = grouped_app();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let summary = draw(&app, 100, 30);
        assert!(summary.contains("6.0 kB"), "{summary}");
        assert!(summary.contains("npm"), "{summary}");
        assert!(summary.contains("Python / pip"), "{summary}");
        assert!(summary.contains("Node.js builds"), "{summary}");

        let report = grouped_report();
        let selected = crate::tui::cleanup_summary::safe_candidate_ids(&report);
        app.plan_mut().build_and_wait(&report, Some(&selected));
        app.plan_mut().request_execution();
        let confirmation = draw(&app, 100, 30);
        assert!(confirmation.contains("6.0 kB"), "{confirmation}");
        assert!(confirmation.contains("Includes:"), "{confirmation}");

        app.plan_mut().approve();
        app.poll();
        let result = draw(&app, 100, 30);
        assert!(result.contains("Moved 3 item(s) (6.0 kB)"), "{result}");
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one explicit fixture matrix
    fn guided_screens_pass_the_rendered_jargon_lint() {
        let banned = [
            "quarantine",
            "candidate",
            "plan",
            "manifest",
            "fingerprint",
            "evidence",
            "allocated",
            "basis",
            "identity",
            "inode",
            "recovery_required",
            "sqlite",
            "database",
            "scan",
            "discovery",
            "recovered",
        ];
        let mut summary_app = home_with_discovery();
        summary_app.on_key(key(crossterm::event::KeyCode::Enter));
        let mut confirmation = grouped_app();
        let report = grouped_report();
        let selected = crate::tui::cleanup_summary::safe_candidate_ids(&report);
        confirmation
            .plan_mut()
            .build_and_wait(&report, Some(&selected));
        confirmation.plan_mut().request_execution();
        confirmation.on_key(key(crossterm::event::KeyCode::Enter));
        let mut result = home_with_discovery();
        result.plan_mut().build_and_wait(&discovery_report(), None);
        result.plan_mut().request_execution();
        result.on_key(key(crossterm::event::KeyCode::Enter));
        result.plan_mut().approve();
        result.poll();
        let mut held = cleanup_app();
        held.on_key(key(crossterm::event::KeyCode::Char('r')));
        let mut help_app = home_with_discovery();
        help_app.on_key(key(crossterm::event::KeyCode::Char('?')));
        let mut error_home = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Err("candidate plan scan failure".to_owned()),
        );
        error_home.start_scan();
        let zero = zero_app();
        let apps = vec![
            idle_app(),
            home_with_discovery(),
            summary_app,
            confirmation,
            result,
            held,
            help_app,
            zero,
            error_home,
        ];
        for app in apps {
            for (width, height) in [(80, 24), (40, 12)] {
                let text = draw(&app, width, height).to_lowercase();
                for word in banned {
                    assert!(
                        !text.contains(word),
                        "{word:?} leaked at {width}x{height}: {text}"
                    );
                }
                for unit in ["kib", "mib", "gib"] {
                    assert!(
                        !text.contains(unit),
                        "{unit:?} leaked at {width}x{height}: {text}"
                    );
                }
            }
        }
    }

    #[test]
    fn segmented_disk_bar_and_legend_render_after_a_check() {
        let app = home_with_discovery();
        let text = draw(&app, 100, 30);
        assert!(text.contains("safe to clean"), "{text}");
        assert!(text.contains("needs decision"), "{text}");
        assert!(text.contains("kept safe"), "{text}");
        assert!(text.contains("not touched"), "{text}");
        assert!(text.contains("free"), "{text}");
        assert!(text.contains('[') && text.contains(']'), "{text}");

        let narrow = draw(&app, 40, 12);
        assert!(narrow.contains("ESTIMATED SAFE CLEANUP"), "{narrow}");
        assert!(narrow.contains('['), "{narrow}");
    }

    #[test]
    fn result_uses_two_stage_bars_and_never_greens_moved_data() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.plan_mut().approve();
        app.poll();
        let text = draw(&app, 100, 30);
        assert!(text.contains("YOUR DISK BEFORE"), "{text}");
        assert!(text.contains("YOUR DISK AFTER"), "{text}");
        assert!(text.contains("MOVED"), "{text}");
        assert!(text.contains("FREED"), "{text}");
        assert!(text.contains("not freed yet"), "{text}");
        assert!(text.contains("still on disk"), "{text}");
        assert!(!text.contains("recovered"), "{text}");

        let narrow = draw(&app, 40, 12);
        assert!(narrow.contains("MOVED"), "{narrow}");
        assert!(narrow.contains("FREED"), "{narrow}");
    }

    #[test]
    fn held_items_are_visible_and_put_back_confirms() {
        let mut app = cleanup_app();
        let home = draw(&app, 100, 30);
        assert!(home.contains("holding area"), "{home}");
        assert!(home.contains("Press r to put items back"), "{home}");
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        assert_eq!(app.view(), crate::tui::app::View::Holding);
        let holding = draw(&app, 100, 30);
        assert!(holding.contains("HOLDING AREA"), "{holding}");
        assert!(holding.contains("Held item 1"), "{holding}");
        assert!(holding.contains("Put back"), "{holding}");
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        let confirm = draw(&app, 100, 30);
        assert!(confirm.contains("Put this item back?"), "{confirm}");
        assert!(confirm.contains("[ Y ] Yes"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(!app.quarantine().is_confirming_restore());
    }

    #[test]
    fn nothing_safe_lists_where_space_goes_without_paths() {
        let mut app = grouped_app();
        app.discovery_mut().start();
        app.poll();
        let report = review_only_report();
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery { report })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ImmediateCleanup);
        let mut empty = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![volume()],
                },
            })),
            vec![volume()],
            Ok(ScanRequest::new(std::env::temp_dir())),
        )
        .with_discovery(state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        empty.discovery_mut().start();
        empty.poll();
        empty.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&empty, 100, 30);
        assert!(text.contains("NOTHING SAFE TO CLEAN"), "{text}");
        assert!(text.contains("WHERE YOUR SPACE GOES"), "{text}");
        assert!(text.contains("kept safe — not touched"), "{text}");
        assert!(text.contains("needs your decision — not touched"), "{text}");
        assert!(!text.contains("/home/dev"), "{text}");
    }

    #[test]
    fn advanced_overview_still_renders_its_five_screen_shell() {
        let mut app = idle_app();
        app.enter_advanced();
        let wide = draw(&app, 80, 24);
        assert!(wide.contains("start here"), "{wide}");
        assert!(wide.contains("Press s"), "{wide}");
        let narrow = draw(&app, 40, 12);
        assert!(
            narrow.contains("dashboard") || narrow.contains("overview"),
            "{narrow}"
        );
    }

    #[test]
    fn first_run_shows_the_safe_next_action_and_workflow() {
        let text = draw(&idle_app(), 110, 32);
        assert!(text.contains("READY TO CHECK"), "{text}");
        assert!(text.contains("[ ENTER ] Check my disk"), "{text}");
        assert!(
            text.contains("Nothing changes until you review and approve."),
            "{text}"
        );
        assert!(text.contains("d details"), "{text}");
        assert!(text.contains("Your disk:"), "{text}");
    }

    #[test]
    fn scanning_state_is_clearly_labelled() {
        let text = draw(&scanning_app(), 110, 32);
        assert!(text.contains("CHECKING YOUR DISK"), "{text}");
        assert!(text.contains("This only looks"), "{text}");
        assert!(text.contains("Checking…"), "{text}");
    }

    #[test]
    fn results_view_reports_an_active_scan_or_failure_instead_of_an_empty_state() {
        let mut scanning = scanning_app();
        scanning.toggle_view();
        let text = draw(&scanning, 110, 32);
        assert!(text.contains("Scanning now"), "{text}");
        assert!(text.contains("read-only"), "{text}");

        let mut failed = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: summary(),
                    volumes: vec![],
                },
            })),
            vec![],
            Err("home directory unavailable".to_owned()),
        );
        failed.start_scan();
        let text = draw(&failed, 110, 32);
        assert!(text.contains("CHECK COULD NOT FINISH"), "{text}");
        assert!(text.contains("The check could not finish."), "{text}");
    }

    #[test]
    fn completed_scan_shows_files_directories_errors_and_estimates() {
        let text = draw(&app_with_result(), 120, 34);
        assert!(text.contains("Files inspected"), "{text}");
        assert!(text.contains("Directories inspected"), "{text}");
        assert!(text.contains("On-disk size"), "{text}");
        assert!(text.contains("Access problems"), "{text}");
        assert!(text.contains("Potential cleanup") || text.contains("No candidate review yet"));
        assert!(text.contains("estimate") || text.contains("estimated"));
        assert!(text.contains("scan complete"), "{text}");
    }

    #[test]
    fn welcome_renders_branding_and_actual_disk_usage() {
        let mut app = idle_app();
        app.start_welcome();
        let text = draw(&app, 100, 30);
        assert!(text.contains("DISK CLEANUP UTILITY"), "{text}");
        assert!(text.contains("Your disk:"), "{text}");
        assert!(text.contains("(60%)"), "{text}");
        assert!(text.contains("Press ENTER to begin"), "{text}");
        assert!(
            text.contains('█') || text.contains('#'),
            "wordmark cells missing: {text}"
        );
        assert!(text.contains("? help          q quit"), "{text}");
    }

    #[test]
    fn welcome_shows_unavailable_instead_of_invented_values() {
        let mut app = App::new(
            Box::new(Arc::new(ImmediateService {
                report: ScanReport {
                    summary: ScanSummary::empty(&ScanRequest::new(std::env::temp_dir())),
                    volumes: Vec::new(),
                },
            })),
            Vec::new(),
            Ok(ScanRequest::new(std::env::temp_dir())),
        );
        app.start_welcome();
        let text = draw(&app, 90, 24);
        assert!(text.contains("Disk usage unavailable"), "{text}");
        assert!(!text.contains("Your disk:"), "{text}");
    }

    #[test]
    fn welcome_survives_narrow_dimensions_and_resize() {
        let mut app = idle_app();
        app.start_welcome();
        let backend = TestBackend::new(40, 12);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render(frame, &app))
            .expect("narrow draw");
        let narrow: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(narrow.contains("DISK CLEANUP UTILITY"), "{narrow}");
        assert!(narrow.contains("Your disk:"), "{narrow}");
        assert!(narrow.contains("ENTER"), "{narrow}");
        assert!(narrow.contains("? help"), "{narrow}");

        terminal.backend_mut().resize(100, 30);
        terminal
            .draw(|frame| render(frame, &app))
            .expect("resized draw");
        let wide: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(wide.contains("Free up space. Stay in control."), "{wide}");
    }

    #[test]
    fn empty_results_have_a_useful_empty_state() {
        let text = draw(&empty_results_app(), 110, 32);
        assert!(text.contains("Files inspected"), "{text}");
        assert!(text.contains("No candidate review yet"), "{text}");
        assert!(
            text.contains("press d") || text.contains("Press d"),
            "{text}"
        );
    }

    #[test]
    fn inaccessible_locations_are_listed_not_hidden() {
        let text = draw(&error_results_app(), 120, 36);
        assert!(text.contains("Access problems"), "{text}");
        assert!(text.contains("/home/dev/locked"), "{text}");
        assert!(text.contains("permission denied"), "{text}");
        assert!(text.contains("could not be fully inspected"), "{text}");
    }

    #[test]
    fn contextual_help_opens_and_matches_the_footer() {
        let mut app = app_with_result();
        app.enter_advanced();
        let before = draw(&app, 120, 34);
        assert!(before.contains('?'), "{before}");
        app.on_key(key(crossterm::event::KeyCode::Char('?')));
        assert!(app.help_visible());
        let help = draw(&app, 120, 34);
        assert!(help.contains("Keyboard help"), "{help}");
        assert!(help.contains("Safety"), "{help}");
        assert!(help.contains("Quarantine is reversible"), "{help}");
        assert!(help.contains("tab"), "{help}");
        assert!(help.contains('q'), "{help}");
        app.on_key(key(crossterm::event::KeyCode::Char('?')));
        assert!(!app.help_visible());
    }

    #[test]
    fn footer_and_help_share_the_same_contextual_actions() {
        let mut app = app_with_result();
        app.enter_advanced();
        let footer = draw(&app, 140, 34);
        let shortcuts = super::context_shortcuts(&app);
        for shortcut in &shortcuts {
            assert!(
                footer.contains(shortcut.action) || footer.contains(shortcut.key),
                "footer missing {} / {}: {footer}",
                shortcut.key,
                shortcut.action
            );
        }
        app.on_key(key(crossterm::event::KeyCode::Char('?')));
        let help = draw(&app, 140, 34);
        for shortcut in &shortcuts {
            assert!(
                help.contains(shortcut.action),
                "help missing {}",
                shortcut.action
            );
            assert!(
                help.contains(shortcut.detail),
                "help missing detail for {}",
                shortcut.action
            );
        }
    }

    #[test]
    fn help_does_not_offer_unavailable_later_stages() {
        let app = idle_app();
        let help = {
            let mut app = app;
            app.on_key(key(crossterm::event::KeyCode::Char('?')));
            draw(&app, 120, 34)
        };
        assert!(!help.contains("Prepare a plan"), "{help}");
        assert!(!help.contains("explicit approval"), "{help}");
        assert!(
            !help.contains("Move the selected quarantined item back"),
            "{help}"
        );
        assert!(help.contains("Holding area"), "{help}");
        assert!(help.contains("Checking only looks"), "{help}");
    }

    #[test]
    fn recovery_attention_is_plainly_labelled() {
        let text = draw(&recovery_app(), 120, 34);
        assert!(text.contains("needs attention"), "{text}");
        assert!(
            text.contains("Recovery") || text.contains("recovery"),
            "{text}"
        );
        assert!(
            text.contains("Quarantine") || text.contains("quarantine"),
            "{text}"
        );
    }

    #[test]
    fn all_views_render_at_a_narrow_size() {
        let mut plan = cleanup_app();
        plan.toggle_view();
        plan.toggle_view(); // Results -> Review / Plan
        let mut quarantine = cleanup_app();
        for _ in 0..3 {
            quarantine.toggle_view(); // -> Quarantine / Restore
        }
        let mut help = app_with_result();
        help.on_key(key(crossterm::event::KeyCode::Char('?')));
        let apps: Vec<App> = vec![
            idle_app(),
            app_with_result(),
            discovery_app(),
            plan,
            quarantine,
            recovery_app(),
            help,
        ];
        for app in apps {
            let text = draw(&app, 40, 12);
            assert!(
                text.to_lowercase().contains("cleanforge")
                    || text.contains("Keyboard help")
                    || text.contains("Words used here")
                    || text.contains("Help"),
                "{text}"
            );
        }
    }

    fn draw_lines(app: &App, width: u16, height: u16) -> Vec<String> {
        let text = draw(app, width, height);
        let characters: Vec<char> = text.chars().collect();
        characters
            .chunks(usize::from(width))
            .map(|row| row.iter().collect())
            .collect()
    }

    fn chars_at(line: &str, start: usize, len: usize) -> String {
        line.chars().skip(start).take(len).collect()
    }

    #[test]
    fn summary_table_columns_align_at_every_width() {
        let app = table_summary_app();
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        let glyphs = crate::tui::guided::BarGlyphs::unicode();
        for (width, height) in [(100_u16, 30_u16), (80, 24)] {
            let lines = draw_lines(&app, width, height);
            let header = lines
                .iter()
                .find(|line| line.contains("CATEGORY"))
                .expect("table header");
            let category_x = header.find("CATEGORY").expect("category column");
            let status_x = header.find("STATUS").expect("status column");
            let share_token = header.find("SHARE OF SAFE CLEANUP").expect("share column");
            let share_x = share_token - 1;
            let disk_x = share_x - 1 - 9;
            assert_eq!(chars_at(header, disk_x, 9).trim(), "ON DISK");
            assert_eq!(chars_at(header, status_x, 6), "STATUS");
            assert_eq!(
                chars_at(header, category_x, 16).trim(),
                "CATEGORY",
                "header must start every column at the same edge as rows"
            );

            let mut rows = 0_usize;
            let mut bar_start = None;
            for line in &lines {
                assert_eq!(line.chars().count(), usize::from(width), "line {line:?}");
                let name = chars_at(line, category_x, 16);
                let Some(group) = summary
                    .groups
                    .iter()
                    .find(|group| group.group.name() == name.trim())
                else {
                    continue;
                };
                rows += 1;
                // Text columns are left-aligned and cannot bleed into each other.
                assert_eq!(chars_at(line, status_x - 1, 1), " ");
                assert_ne!(chars_at(line, status_x, 1).trim(), "");
                assert_eq!(chars_at(line, disk_x - 1, 1), " ");
                // ON DISK is right-aligned inside its nine-cell field.
                let disk = chars_at(line, disk_x, 9);
                let expected = if group.safe_bytes > 0 {
                    crate::tui::guided::format_size(group.safe_bytes)
                } else {
                    "—".to_owned()
                };
                assert_eq!(disk.trim(), expected);
                if disk.chars().count() > expected.chars().count() {
                    assert!(
                        disk.starts_with(' '),
                        "size must be right-aligned: {disk:?}"
                    );
                }
                // Equal bar start and width on every row.
                let bar = chars_at(line, share_x, 22);
                assert_eq!(
                    line.trim_end().chars().count(),
                    share_x + 22,
                    "share bar must end at the table edge: {line:?}"
                );
                assert_eq!(bar.chars().next(), Some('['), "{bar:?}");
                assert_eq!(bar.chars().last(), Some(']'), "{bar:?}");
                match bar_start {
                    Some(start) => assert_eq!(start, share_x),
                    None => bar_start = Some(share_x),
                }
                let filled = bar.chars().filter(|glyph| *glyph == glyphs.safe).count();
                if group.safe_bytes == 0 {
                    assert_eq!(filled, 0, "zero rows must not show a filled bar: {bar:?}");
                } else {
                    assert!(filled >= 1, "non-zero rows need at least one cell: {bar:?}");
                }
            }
            assert_eq!(rows, summary.groups.len(), "every group row must render");
            assert_eq!(bar_start, Some(share_x));
        }
    }

    #[test]
    fn summary_table_drops_bars_before_status_at_mid_width() {
        let lines = draw_lines(&table_summary_app(), 70, 20);
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        let header = lines
            .iter()
            .find(|line| line.contains("CATEGORY"))
            .expect("table header");
        assert!(
            !header.contains("SHARE"),
            "bar column must drop first: {header:?}"
        );
        assert!(header.contains("ON DISK"), "{header:?}");
        let category_x = header.find("CATEGORY").expect("category");
        let disk_x = header.find("ON DISK").expect("on disk") - 2;
        for line in &lines {
            assert_eq!(line.chars().count(), 70, "line {line:?}");
        }
        for group in &summary.groups {
            let line = lines
                .iter()
                .find(|line| chars_at(line, category_x, 16).trim() == group.group.name())
                .unwrap_or_else(|| panic!("missing row {}", group.group.name()));
            assert_eq!(chars_at(line, disk_x - 1, 1), " ", "{line:?}");
            assert_eq!(
                line.trim_end().chars().count(),
                disk_x + 9,
                "ON DISK must end the row: {line:?}"
            );
            let disk = chars_at(line, disk_x, 9);
            let expected = if group.safe_bytes > 0 {
                crate::tui::guided::format_size(group.safe_bytes)
            } else {
                "—".to_owned()
            };
            assert_eq!(disk.trim(), expected);
        }
    }

    #[test]
    fn summary_table_hides_bars_and_status_at_forty_columns() {
        let app = table_summary_app();
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        let lines = draw_lines(&app, 40, 12);
        assert!(
            !lines.iter().any(|line| line.contains("CATEGORY")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("SHARE")),
            "{lines:?}"
        );
        let size_x = 40_usize - 9;
        let mut rows = 0;
        for line in &lines {
            let name = chars_at(line, 0, size_x).trim_end().to_owned();
            let Some(group) = summary
                .groups
                .iter()
                .find(|group| group.group.name() == name)
            else {
                continue;
            };
            rows += 1;
            let size = chars_at(line, size_x, 9);
            let expected = if group.safe_bytes > 0 {
                crate::tui::guided::format_size(group.safe_bytes)
            } else {
                "—".to_owned()
            };
            assert_eq!(size.trim(), expected, "{line:?}");
        }
        assert_eq!(rows, summary.groups.len(), "name and size rows: {lines:?}");
    }

    #[test]
    fn summary_legend_reconciles_with_header_counts() {
        let app = table_summary_app();
        let lines = draw_lines(&app, 100, 30);
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        for (label, value) in [
            ("Safe to clean", summary.safe_bytes),
            ("Needs your decision", summary.review_bytes),
            ("Kept safe", summary.protected_bytes),
        ] {
            let line = lines
                .iter()
                .find(|line| line.contains(label))
                .unwrap_or_else(|| panic!("missing legend row {label}"));
            assert!(
                line.trim_end()
                    .ends_with(&crate::tui::guided::format_size(value)),
                "legend {label} must end with its size: {line:?}"
            );
        }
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
        let totals = lines
            .iter()
            .find(|line| line.contains(" safe │") || line.contains(" safe · "))
            .expect("totals line");
        assert!(totals.contains(&format!(
            "{} safe",
            crate::tui::guided::format_count(summary.safe_items)
        )));
    }

    #[test]
    fn summary_ascii_fallback_has_no_non_ascii_characters() {
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        let usage = crate::tui::welcome::DiskUsage {
            used_bytes: volume().used_bytes,
            total_bytes: volume().total_bytes,
        };
        let (_, lines) = super::summary_table_lines(
            &summary,
            Some(usage),
            100,
            25,
            24,
            crate::tui::guided::BarGlyphs::ascii(),
        );
        assert!(lines.len() > 10);
        for line in &lines {
            let text: String = line
                .spans
                .iter()
                .map(|span| span.content.to_string())
                .collect();
            assert!(
                text.is_ascii(),
                "ASCII fallback leaked non-ASCII text: {text:?}"
            );
        }
    }

    #[test]
    fn summary_status_keeps_counts_within_its_column() {
        let summary = crate::tui::cleanup_summary::summarize(&table_report());
        let node = summary
            .groups
            .iter()
            .find(|group| group.group.name() == "Node.js builds")
            .expect("node group");
        for width in [8_usize, 12, 16, 20, 24, 30, 40] {
            let status = node.status_text(width, false);
            assert!(
                status.chars().count() <= width,
                "{width}: {status:?} must fit"
            );
        }
        let status = node.status_text(40, false);
        assert!(status.contains('1'), "{status}");
        assert!(status.contains("kept"), "{status}");
        let compact = node.status_text(24, false);
        assert!(compact.contains("kept"), "{compact}");
    }

    #[test]
    fn terminal_capture_for_manual_review() {
        if std::env::var_os("CLEANFORGE_CAPTURE").is_none() {
            return;
        }
        let mut review = discovery_app();
        review.start_scan();
        review.poll();
        let mut approval = cleanup_app();
        approval.start_scan();
        approval.poll();
        approval.discovery_mut().start();
        approval.poll();
        approval.toggle_view(); // Results -> Review / Plan
        approval.plan_mut().request_execution();
        let mut quarantine = cleanup_app();
        quarantine.start_scan();
        quarantine.poll();
        quarantine.discovery_mut().start();
        quarantine.poll();
        for _ in 0..2 {
            quarantine.toggle_view();
        }
        let home = home_with_discovery();
        let mut summary = home_with_discovery();
        summary.on_key(key(crossterm::event::KeyCode::Enter));
        let mut confirmation = home_with_discovery();
        confirmation
            .plan_mut()
            .build_and_wait(&discovery_report(), None);
        confirmation.plan_mut().request_execution();
        confirmation.on_key(key(crossterm::event::KeyCode::Enter));
        let mut result = home_with_discovery();
        result.plan_mut().build_and_wait(&discovery_report(), None);
        result.plan_mut().request_execution();
        result.on_key(key(crossterm::event::KeyCode::Enter));
        result.plan_mut().approve();
        result.poll();
        let mut held = cleanup_app();
        held.on_key(key(crossterm::event::KeyCode::Char('r')));
        let mut advanced = idle_app();
        advanced.enter_advanced();
        let new_states: Vec<(&str, App)> = vec![
            ("first-run", idle_app()),
            ("home-with-scan", home),
            ("nothing-safe", zero_app()),
            ("cleanup-summary", summary),
            ("summary-table", table_summary_app()),
            ("cleanup-confirmation", confirmation),
            ("cleanup-result", result),
            ("holding-area", held),
            ("advanced-overview", advanced),
        ];
        for (name, app) in new_states {
            for (width, height) in [(100_u16, 30_u16), (80, 24), (40, 12)] {
                println!("===== {name} {width}x{height} =====");
                let text = draw(&app, width, height);
                let characters: Vec<char> = text.chars().collect();
                for row in characters.chunks(usize::from(width)) {
                    println!("{}", row.iter().collect::<String>());
                }
            }
        }
        let states: Vec<(&str, App)> = vec![
            ("completed-scan-technical", app_with_result()),
            ("candidate-review", review),
            ("cleanup-approval", approval),
            ("restore", quarantine),
        ];
        for (name, app) in states {
            println!("===== {name} =====");
            let text = draw(&app, 100, 30);
            let characters: Vec<char> = text.chars().collect();
            for row in characters.chunks(100) {
                println!("{}", row.iter().collect::<String>());
            }
        }
    }

    #[test]
    fn quarantine_view_renders_operations() {
        let mut app = cleanup_app();
        app.toggle_view();
        app.toggle_view();
        app.toggle_view(); // Quarantine
        assert_eq!(app.view(), crate::tui::app::View::Quarantine);

        let text = draw(&app, 120, 40);
        assert!(text.contains("quarantine manager"), "{text}");
        assert!(text.contains("op-ui"));
        assert!(text.contains("quarantined"));
        assert!(text.contains("restore"));
    }

    #[test]
    fn narrow_cleanup_views_still_render() {
        let mut app = cleanup_app();
        app.toggle_view();
        app.toggle_view();
        let text = draw(&app, 60, 18);
        assert!(text.contains("CleanForge"));
        app.toggle_view();
        let text = draw(&app, 60, 18);
        assert!(text.contains("CleanForge"));
    }

    #[test]
    fn narrow_discovery_view_still_renders() {
        let text = draw(&discovery_app(), 60, 18);
        assert!(text.contains("CleanForge"));
    }
}
