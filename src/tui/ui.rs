//! Dashboard rendering.
//!
//! Presentation only: every value comes from [`App`]. No filesystem access and
//! no scanning happens here, which keeps the event loop responsive because
//! scans run on their own worker threads.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::report::format_bytes;

use super::app::{App, ScanStatus, View};
use super::cleanup_summary::{CategoryRow, category_rows, group_for_name};

/// Dark navy background, restrained accents.
pub(crate) mod theme {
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
    pub const BLUE_GREY: Color = Color::Rgb(110, 140, 165);
    pub const DIM: Color = Color::Rgb(92, 86, 104);
}

fn base_style() -> Style {
    Style::default().bg(theme::BACKGROUND).fg(theme::TEXT)
}

pub(crate) fn block(title: &'static str) -> Block<'static> {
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

    if app.ai_setup().is_some() {
        super::agent_ui::render_setup(frame, app, content_rect(area));
        return;
    }

    if app.welcome() {
        let root = app
            .default_request()
            .ok()
            .map(|request| request.root.as_path());
        crate::tui::welcome::render(frame, root, app.volumes(), content_rect(area));
        return;
    }

    match app.view() {
        View::Overview => {
            if app.advanced() {
                render_advanced_overview(frame, app, area);
            } else {
                render_disk_overview(frame, app, content_rect(area));
            }
        }
        View::Results => render_results(frame, app, area),
        View::Discovery => render_review(frame, app, area),
        View::Quarantine => render_quarantine(frame, app, area),
        View::Sqlite => render_sqlite(frame, app, area),
        View::Summary => render_cleanup_results(frame, app, content_rect(area)),
        View::Review => render_cleanup_review(frame, app, area),
        View::Why => render_why(frame, app, content_rect(area)),
        View::OpenCode => {
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            render_opencode(frame, app, content_rect(area));
            #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
            render_opencode_unavailable(frame, content_rect(area));
        }
        View::Outcome => render_recovery_summary(frame, app, content_rect(area)),
        View::AiSettings => super::agent_ui::render_ai_settings(frame, app, content_rect(area)),
        View::Agent => super::agent_ui::render_agent(frame, app, area),
        View::Holding => render_holding(frame, app, content_rect(area)),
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

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    let mut text: String = value.chars().take(max.saturating_sub(1)).collect();
    text.push('…');
    text
}

pub(crate) fn render_body(frame: &mut Frame<'_>, lines: Vec<Line<'static>>, area: Rect) {
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

pub(crate) fn action_footer(frame: &mut Frame<'_>, area: Rect, action: &str, hint: &str) {
    let hint = if crate::tui::guided::ascii_glyphs() {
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
    frame.render_widget(Paragraph::new(lines), area);
}

/// Readable cap for the left-anchored content column. Wide terminals
/// use up to this many columns (was 90, which left half of a ~170-col
/// terminal empty); narrow terminals always get the full width minus
/// margins.
const CONTENT_MAX_WIDTH: u16 = 160;
const CONTENT_MARGIN: u16 = 2;

/// One shared content column for guided screens, anchored at the left margin.
fn content_rect(area: Rect) -> Rect {
    let margin = CONTENT_MARGIN.min(area.width);
    let width = area
        .width
        .saturating_sub(margin.saturating_mul(2))
        .clamp(1, CONTENT_MAX_WIDTH);
    Rect {
        x: area.x + margin,
        y: area.y,
        width,
        height: area.height,
    }
}

/// Draw a plain proportional bar occupying exactly `width` cells.
fn guided_bar_plain(
    total: u64,
    segments: &[super::bars::Segment],
    width: u16,
    empty: char,
) -> (Line<'static>, bool) {
    let (cells, tiny) = super::bars::layout(width, total, segments, empty);
    let spans: Vec<Span<'static>> = cells
        .into_iter()
        .map(|cell| {
            if cell.glyph == ' ' {
                Span::raw(" ")
            } else {
                Span::styled(
                    cell.glyph.to_string(),
                    cell.color
                        .map_or_else(Style::default, |color| Style::default().fg(color)),
                )
            }
        })
        .collect();
    (Line::from(spans), tiny)
}

fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let extra = usize::from(!current.is_empty());
        if !current.is_empty() && current.chars().count() + extra + word.chars().count() > width {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

fn disk_text_line(usage: Option<super::welcome::DiskUsage>, width: u16) -> Line<'static> {
    match usage {
        Some(usage) if width < 42 => Line::from(Span::styled(
            format!(
                "Disk: {} / {} ({}%)",
                crate::tui::guided::format_size(usage.used_bytes),
                crate::tui::guided::format_size(usage.total_bytes),
                super::welcome::used_percent(usage.used_bytes, usage.total_bytes)
            ),
            Style::default().fg(theme::TEXT),
        )),
        Some(usage) => Line::from(Span::styled(
            format!(
                "Your disk: {} used of {} ({}%)",
                crate::tui::guided::format_size(usage.used_bytes),
                crate::tui::guided::format_size(usage.total_bytes),
                super::welcome::used_percent(usage.used_bytes, usage.total_bytes)
            ),
            Style::default().fg(theme::TEXT),
        )),
        None => Line::from(Span::styled(
            "Disk usage unavailable",
            Style::default().fg(theme::MUTED),
        )),
    }
}

#[allow(clippy::too_many_lines)] // one disk overview
fn render_disk_overview(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    let logo = if area.height >= 30 {
        home_logo(width)
    } else {
        vec![Line::from(Span::styled(
            "CLEANFORGE",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        ))]
    };
    let logo_height = u16::try_from(logo.len()).unwrap_or(0);
    let chunks = Layout::vertical([
        Constraint::Length(logo_height),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    frame.render_widget(Paragraph::new(logo), chunks[0]);

    let report = app.discovery().report();
    let scanned = report.is_some();
    let running = app.discovery().status().is_running() || app.status().is_running();
    let failed = matches!(app.discovery().status(), ScanStatus::Failed { .. })
        || matches!(app.status(), ScanStatus::Failed { .. });
    let usage = current_disk(app);
    let mut body: Vec<Line<'static>> = Vec::new();
    if area.height >= 18 && !running && !failed {
        body.push(Line::from(Span::styled(
            "Free up space. Stay in control.",
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(""));
        if !scanned {
            body.push(Line::from(Span::styled(
                "Let's find what you can safely remove.",
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(""));
        }
    }
    body.push(disk_text_line(usage, width));
    if let Some(usage) = usage {
        let used = usage.used_bytes.min(usage.total_bytes);
        let (bar, _) = guided_bar_plain(
            usage.total_bytes,
            &[super::bars::Segment {
                bytes: used,
                glyph: super::guided::BarGlyphs::current().untouched,
                color: Some(theme::DIM),
            }],
            width,
            super::guided::BarGlyphs::current().free,
        );
        body.push(bar);
        if area.height >= 20 {
            body.push(Line::from(Span::styled(
                format!(
                    "Available: {}",
                    super::guided::format_size(usage.total_bytes.saturating_sub(used))
                ),
                Style::default().fg(theme::TEXT),
            )));
        }
    }
    if area.height >= 18 {
        body.push(Line::from(Span::styled(
            "─".repeat(usize::from(width)),
            Style::default().fg(theme::BORDER),
        )));
    }

    if running {
        body.push(Line::from(Span::styled(
            "SCANNING YOUR DISK",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        let snapshot = if app.discovery().status().is_running() {
            app.discovery().progress().snapshot()
        } else {
            app.progress().snapshot()
        };
        let cells = usize::from(width);
        let filled = usize::try_from(snapshot.files / 2)
            .unwrap_or(usize::MAX)
            .min(cells);
        let glyphs = super::guided::BarGlyphs::current();
        let mut bar = String::new();
        for index in 0..cells {
            bar.push(if index < filled {
                glyphs.safe
            } else {
                glyphs.empty
            });
        }
        body.push(Line::from(Span::styled(
            bar,
            Style::default().fg(theme::GREEN),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "{} files inspected…",
                super::guided::format_count(usize::try_from(snapshot.files).unwrap_or(usize::MAX))
            ),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            "This only looks. Nothing is moved or deleted.",
            Style::default().fg(theme::MUTED),
        )));
    } else if failed {
        body.push(Line::from(Span::styled(
            "SCAN COULD NOT FINISH",
            Style::default().fg(theme::AMBER),
        )));
        for line in wrap_words(super::guided::CHECK_FAILED, usize::from(width)) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::TEXT),
            )));
        }
    } else {
        body.push(Line::from(Span::styled(
            "Cleanup opportunities",
            Style::default().fg(theme::MUTED),
        )));
        let summary = app.cleanup_summary();
        let rows = summary.as_ref().map_or_else(
            || category_rows(&super::cleanup_summary::CleanupSummary::default()),
            category_rows,
        );
        let (held_count, held_bytes) = app.held_summary();
        let reserve = if held_count > 0 { 2 } else { 0 };
        let shown = usize::from(chunks[1].height)
            .saturating_sub(body.len())
            .saturating_sub(reserve)
            .max(1)
            .min(rows.len());
        for row in rows.iter().take(shown) {
            let name_width = usize::from(width).saturating_sub(18).clamp(8, 24);
            let status = overview_status(app, row, scanned, usize::from(width));
            body.push(Line::from(vec![
                Span::styled(
                    format!("{:<name_width$}", truncate_chars(row.name, name_width)),
                    Style::default().fg(theme::TEXT),
                ),
                Span::raw("  "),
                Span::styled(status.0, Style::default().fg(status.1)),
            ]));
        }
        if held_count > 0 {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                format!(
                    "{} item(s) in safety storage ({}). Press r to restore.",
                    super::guided::format_count(held_count),
                    super::guided::format_size(held_bytes)
                ),
                Style::default().fg(theme::TEXT),
            )));
        }
        if let Some(notice) = app.notice() {
            body.push(Line::from(Span::styled(
                notice.to_owned(),
                Style::default().fg(theme::AMBER),
            )));
        }
    }
    render_body(frame, body, chunks[1]);

    let recheck = app.opencode_status().recheckable();
    let (action, hint) = if running {
        (
            "Scanning…",
            "This only checks   ·   ? help   ·   q quit".to_owned(),
        )
    } else if failed {
        ("[ ENTER ] Try again", "? help   ·   q quit".to_owned())
    } else if scanned {
        (
            "[ ENTER ] Review & clean",
            if width < 60 {
                "S rescan · d details · i AI check · ? help".to_owned()
            } else {
                "S rescan   ·   d details   ·   i AI check   ·   m AI settings   ·   ? help   ·   q quit".to_owned()
            },
        )
    } else {
        (
            "[ ENTER ] Scan my computer",
            if width < 60 {
                "d details   ·   ? help   ·   q quit".to_owned()
            } else {
                "i check with AI   ·   m AI settings   ·   d details   ·   ? help   ·   q quit"
                    .to_owned()
            },
        )
    };
    let hint = if running {
        hint
    } else {
        with_recheck(&hint, recheck)
    };
    let hint = if !running && scanned && app.opencode_maintenance_available() {
        format!("{hint} · o OpenCode")
    } else {
        hint
    };
    action_footer(frame, chunks[2], action, &hint);
}

/// Offer `t check again` ahead of the existing hint when a recheck is useful.
fn with_recheck(hint: &str, recheck: bool) -> String {
    if !recheck {
        return hint.to_owned();
    }
    if let Some((head, tail)) = hint.split_once("   ·   ") {
        return format!("t check again   ·   {head}   ·   {tail}");
    }
    if let Some((head, tail)) = hint.split_once(" · ") {
        return format!("t check again · {head} · {tail}");
    }
    format!("t check again · {hint}")
}

fn overview_status(
    app: &App,
    row: &CategoryRow,
    scanned: bool,
    width: usize,
) -> (String, ratatui::style::Color) {
    // A specific `OpenCode` safety condition outranks the scan placeholder:
    // it is already known before anything is scanned, and it is what blocks
    // cleanup. Both helpers answer only when a probe actually produced a
    // verdict, so an unchecked database still reads "Not scanned". The
    // "not included in this version" notice still waits for a scan, exactly
    // as before, so an unscanned row keeps its ordinary placeholder.
    if row.name == "OpenCode" {
        let status = app.opencode_status();
        let width = u16::try_from(width).unwrap_or(u16::MAX);
        if let Some(label) = opencode_attention_label(status, width)
            && (scanned || status.blocked().is_some())
        {
            return label;
        }
        if let Some(label) = opencode_clear_label(status, width) {
            return label;
        }
    }
    if !scanned {
        return ("Not scanned".to_owned(), theme::MUTED);
    }
    if row.has_safe() {
        if width < 50 {
            ("Safe to clean".to_owned(), theme::GREEN)
        } else {
            (
                format!(
                    "Safe to clean · {}",
                    super::guided::format_size(row.safe_bytes)
                ),
                theme::GREEN,
            )
        }
    } else if row.needs_attention() {
        attention_label(app, row, u16::try_from(width).unwrap_or(u16::MAX))
    } else {
        ("No cleanup found".to_owned(), theme::MUTED)
    }
}

fn checking_phrase(count: usize) -> String {
    if count == 1 {
        "1 item needs safety check".to_owned()
    } else {
        format!("{} items need checking", super::guided::format_count(count))
    }
}

/// The specific condition that keeps the `OpenCode` database from being safe.
///
/// Returns `None` only when the full safety probe proved the database safe,
/// or when the feature or database is simply not present.
fn opencode_attention_label(
    status: crate::tui::app::OpenCodeStatus,
    width: u16,
) -> Option<(String, ratatui::style::Color)> {
    if !status.supported {
        return Some((
            "This feature is not included in this version".to_owned(),
            theme::MUTED,
        ));
    }
    if !status.available {
        return None;
    }
    let blocked = status.blocked()?;
    let color = if blocked == crate::tui::app::OpenCodeBlocked::Unverified {
        theme::MUTED
    } else {
        theme::AMBER
    };
    Some((blocked.label(width >= 60).to_owned(), color))
}

/// Positive `OpenCode` verdict: a finished probe that found nothing blocking.
///
/// Deliberately not green — `OpenCode` data stays protected, so "closed" must
/// never read as "safe to clean".
fn opencode_clear_label(
    status: crate::tui::app::OpenCodeStatus,
    width: u16,
) -> Option<(String, ratatui::style::Color)> {
    if !status.supported || !status.available || !status.is_proven_safe() {
        return None;
    }
    Some((
        if width >= 60 {
            "Fully closed"
        } else {
            "Closed"
        }
        .to_owned(),
        theme::MUTED,
    ))
}

fn attention_label(app: &App, row: &CategoryRow, width: u16) -> (String, ratatui::style::Color) {
    if row.name == "OpenCode"
        && let Some(label) = opencode_attention_label(app.opencode_status(), width)
    {
        return label;
    }
    if row.review_items > 0 {
        if width < 60 {
            ("Checking".to_owned(), theme::AMBER)
        } else {
            (checking_phrase(row.review_items), theme::AMBER)
        }
    } else if row.protected_items > 0 {
        ("Kept safe".to_owned(), theme::MUTED)
    } else {
        ("Size not verified".to_owned(), theme::MUTED)
    }
}

fn rule_line(width: u16) -> Line<'static> {
    Line::from(Span::styled(
        "─".repeat(usize::from(width)),
        Style::default().fg(theme::BORDER),
    ))
}

fn list_name_width(width: u16) -> usize {
    if width >= 120 {
        36
    } else if width >= 80 {
        28
    } else if width < 60 {
        14
    } else {
        24
    }
}

fn why_explanation(name: &str) -> &'static str {
    match name {
        "npm / Node.js" => {
            "These are downloaded npm packages and rebuildable Node.js build output. npm and the project can recreate them."
        }
        "Python caches" => {
            "These are pip downloads and Python caches. They are recreated when packages are installed again."
        }
        "Temporary files" => {
            "These are temporary files and app caches. Applications recreate them as needed."
        }
        "OpenCode" => {
            "This is OpenCode cache and app data. Sessions, prompts and settings are kept safe."
        }
        "Claude Code" => {
            "Only verified regenerable Claude Code cache can be cleaned. Session history (JSONL), projects, credentials and settings are user data and stay kept safe."
        }
        _ => "Other verified cleanup items. Unknown files are kept safe.",
    }
}

fn opencode_message(status: crate::tui::app::OpenCodeStatus) -> &'static str {
    use crate::tui::app::OpenCodeProbe;
    if !status.supported {
        return "SQLite maintenance is not available in this build.";
    }
    if !status.available {
        return "The OpenCode database was not found.";
    }
    // An unchecked database must not be described as free: only a finished
    // probe may claim anything about OpenCode's state.
    match status.probe {
        OpenCodeProbe::Unchecked => "No safety check has run for this database yet.",
        OpenCodeProbe::Running => crate::tui::app::OpenCodeBlocked::Checking.message(),
        OpenCodeProbe::Checked(Some(blocked)) => blocked.message(),
        OpenCodeProbe::Checked(None) => {
            "OpenCode is not running. Database maintenance is available in the Advanced SQLite view."
        }
    }
}

#[allow(clippy::too_many_lines)] // one plain-language explanation
fn render_why(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    let empty = super::cleanup_summary::CleanupSummary::default();
    let summary = app.cleanup_summary();
    let rows = category_rows(summary.as_ref().unwrap_or(&empty));
    let index = app.review_cursor().min(rows.len().saturating_sub(1));
    let row = &rows[index];
    let mut body: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            "WHY IS THIS HERE?",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            row.name,
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    let (status, color) = if row.has_safe() {
        ("Safe to clean".to_owned(), theme::GREEN)
    } else if row.needs_attention() {
        attention_label(app, row, width)
    } else {
        ("No cleanup found".to_owned(), theme::MUTED)
    };
    let size = if row.has_safe() {
        format!(" · {}", super::guided::format_size(row.safe_bytes))
    } else {
        String::new()
    };
    body.push(Line::from(Span::styled(
        format!("{status}{size}"),
        Style::default().fg(color),
    )));
    body.push(Line::from(""));
    for line in wrap_words(why_explanation(row.name), usize::from(width)) {
        body.push(Line::from(Span::styled(
            line,
            Style::default().fg(theme::TEXT),
        )));
    }
    body.push(Line::from(""));
    if row.has_safe() {
        body.push(Line::from(Span::styled(
            "What happens if I remove them?",
            Style::default().fg(theme::MUTED),
        )));
        for line in wrap_words(
            "Files move to safety storage. You can restore them later. Nothing is permanently deleted.",
            usize::from(width),
        ) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::MUTED),
            )));
        }
    } else if row.needs_attention() {
        body.push(Line::from(Span::styled(
            if row.review_items > 0 {
                "Needs safety check: CleanForge needs more evidence before removing this."
            } else {
                "Keep safe: removing this could break an app or project."
            },
            Style::default().fg(theme::AMBER),
        )));
    }
    if row.review_items > 0 {
        body.push(Line::from(""));
        let approved = app.row_review_approved(index);
        body.push(Line::from(Span::styled(
            format!(
                "Needs review: {} ({})",
                super::guided::format_count(row.review_items),
                super::guided::format_size(row.review_bytes)
            ),
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            if approved {
                "Approved by you for cleanup review. Press x to undo; \
                 confirmation still required before anything moves."
            } else {
                "Pressing x approves these items for cleanup review only. \
                 Protected items are never included."
            },
            Style::default().fg(theme::MUTED),
        )));
    }
    if row.name == "OpenCode" {
        body.push(Line::from(""));
        {
            let line = opencode_message(app.opencode_status());
            for wrapped in wrap_words(line, usize::from(width)) {
                body.push(Line::from(Span::styled(
                    wrapped,
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        if let Some(size) = app.opencode_status().size {
            body.push(Line::from(Span::styled(
                format!(
                    "Database size: {} — not counted as recoverable space.",
                    super::guided::format_size(size)
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        // Exact probe diagnostics stay here, out of the short status labels.
        let reasons = app.opencode_reasons();
        if !reasons.is_empty() {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "DETAILS",
                Style::default().fg(theme::ACCENT),
            )));
            for reason in reasons {
                for wrapped in wrap_words(&format!("· {reason}"), usize::from(width)) {
                    body.push(Line::from(Span::styled(
                        wrapped,
                        Style::default().fg(theme::MUTED),
                    )));
                }
            }
        }
    }
    if let Some(notice) = app.notice() {
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            notice.to_owned(),
            Style::default().fg(theme::AMBER),
        )));
    }
    body.push(Line::from(""));
    render_body(frame, body, area_with_footer(area));
    let recheck = row.name == "OpenCode" && app.opencode_status().available;
    let is_opencode = row.name == "OpenCode" && app.opencode_maintenance_available();
    let hint = match (width < 60, recheck, is_opencode) {
        (true, true, _) => "j/k · x review · t check · enter · ? help",
        (true, false, true) => "j/k · x review · o opencode · ? help",
        (true, false, false) => "j/k · x review · enter · ? help",
        (false, true, _) => "j/k switch   ·   x approve review   ·   t check again   ·   ? help",
        (false, false, true) => {
            "j/k switch category   ·   x approve review   ·   o OpenCode   ·   ? help"
        }
        (false, false, false) => "j/k switch category   ·   x approve review   ·   ? help",
    };
    let action = if is_opencode {
        "[ ENTER ] Open OpenCode   [ ESC ] Back"
    } else if row.has_safe() || row.review_items > 0 {
        "[ ENTER ] Review & clean   [ ESC ] Back"
    } else {
        "[ ESC ] Back"
    };
    action_footer(frame, footer_rect(area), action, hint);
}

#[cfg(not(all(target_os = "linux", feature = "sqlite")))]
fn render_opencode_unavailable(frame: &mut Frame<'_>, area: Rect) {
    let body = vec![
        Line::from(Span::styled(
            "OPENCODE CLEANUP",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "This feature is not included in this version.",
            Style::default().fg(theme::TEXT),
        )),
        Line::from(Span::styled(
            "Rebuild with SQLite support to clean OpenCode conversations.",
            Style::default().fg(theme::MUTED),
        )),
    ];
    render_body(frame, body, area_with_footer(area));
    action_footer(
        frame,
        footer_rect(area),
        "[ ENTER ] Back to overview",
        "? help",
    );
}

#[cfg(all(target_os = "linux", feature = "sqlite"))]
fn last_active(timestamp_ms: i64) -> String {
    if timestamp_ms <= 0 {
        return "unknown".to_owned();
    }
    let now = i64::try_from(crate::time::now_unix_millis()).unwrap_or(i64::MAX);
    let days = now.saturating_sub(timestamp_ms) / 86_400_000;
    match days {
        0 => "today".to_owned(),
        1 => "yesterday".to_owned(),
        days if days < 30 => format!("{days} days ago"),
        _ => format!("{} months ago", days / 30),
    }
}

#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[allow(clippy::too_many_lines)] // one guided OpenCode layout
fn render_opencode(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let state = app.opencode();
    let mut body: Vec<Line<'static>> = vec![Line::from(Span::styled(
        "OPENCODE CLEANUP",
        Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    ))];
    match state.phase() {
        crate::tui::opencode::Phase::Checking => {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "Checking whether OpenCode is fully closed…",
                Style::default().fg(theme::TEXT),
            )));
            body.push(Line::from(Span::styled(
                "This also checks for background processes, open files and database locks.",
                Style::default().fg(theme::MUTED),
            )));
        }
        crate::tui::opencode::Phase::Blocked(access) => {
            body.push(Line::from(""));
            if let Some(notice) = state.notice() {
                body.push(Line::from(Span::styled(
                    notice.to_owned(),
                    Style::default().fg(theme::GREEN),
                )));
            }
            if let Some(analysis) = state.analysis()
                && (analysis.freelist_bytes > 0 || analysis.sessions_total > 0)
            {
                body.push(Line::from(Span::styled(
                    format!(
                        "Measured anyway: database {} · freelist {} · {} sessions (kept safe)",
                        super::guided::format_size(analysis.database_bytes),
                        super::guided::format_size(analysis.freelist_bytes),
                        super::guided::format_count(analysis.sessions_total)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if access.incomplete {
                body.push(Line::from(Span::styled(
                    "CleanForge cannot verify that OpenCode is closed.",
                    Style::default().fg(theme::AMBER),
                )));
                body.push(Line::from(Span::styled(
                    "Cleanup cannot continue safely. Close OpenCode completely and try again.",
                    Style::default().fg(theme::MUTED),
                )));
            } else if access.active && !access.processes.is_empty() {
                body.push(Line::from(Span::styled(
                    "OpenCode is using this database.",
                    Style::default().fg(theme::AMBER),
                )));
                body.push(Line::from(Span::styled(
                    "OpenCode must close before database maintenance. \
                     CleanForge can close it for you — nothing is deleted.",
                    Style::default().fg(theme::TEXT),
                )));
                for target in state.shutdown_targets().iter().take(4) {
                    let display_name = target.exe.as_deref().map_or_else(
                        || target.name.clone(),
                        |exe| {
                            exe.rsplit('/')
                                .next()
                                .unwrap_or(exe)
                                .trim_end_matches(" (deleted)")
                                .to_owned()
                        },
                    );
                    body.push(Line::from(Span::styled(
                        format!(
                            "· {} (process {}) — holding the database open",
                            display_name, target.pid
                        ),
                        Style::default().fg(theme::MUTED),
                    )));
                }
                if state.shutdown_running() {
                    body.push(Line::from(Span::styled(
                        "Closing OpenCode…",
                        Style::default().fg(theme::TEXT),
                    )));
                } else if let Some(force) = state.shutdown_confirm() {
                    body.push(Line::from(""));
                    if force {
                        body.push(Line::from(Span::styled(
                            "Force stop OpenCode?",
                            Style::default().fg(theme::RED).add_modifier(Modifier::BOLD),
                        )));
                        body.push(Line::from(Span::styled(
                            "Force stopping can interrupt ongoing work. SQLite may \
                             need recovery and uncommitted work could be lost.",
                            Style::default().fg(theme::AMBER),
                        )));
                    } else {
                        body.push(Line::from(Span::styled(
                            "Close OpenCode safely?",
                            Style::default()
                                .fg(theme::TEXT)
                                .add_modifier(Modifier::BOLD),
                        )));
                        body.push(Line::from(Span::styled(
                            "CleanForge will ask OpenCode to close, wait a few \
                             seconds, then re-check the database.",
                            Style::default().fg(theme::MUTED),
                        )));
                    }
                }
                if let Some(message) = state.shutdown_message() {
                    body.push(Line::from(Span::styled(
                        message.to_owned(),
                        Style::default().fg(theme::AMBER),
                    )));
                }
            } else if access.active {
                body.push(Line::from(Span::styled(
                    "OpenCode's database is still open or locked.",
                    Style::default().fg(theme::AMBER),
                )));
                body.push(Line::from(Span::styled(
                    "Wait a moment after closing OpenCode, then check again.",
                    Style::default().fg(theme::MUTED),
                )));
            } else if access.journal_present {
                body.push(Line::from(Span::styled(
                    "The database still has an unfinished change.",
                    Style::default().fg(theme::AMBER),
                )));
                body.push(Line::from(Span::styled(
                    "Close OpenCode, wait, then check again.",
                    Style::default().fg(theme::MUTED),
                )));
            } else {
                body.push(Line::from(Span::styled(
                    "Cleanup is not safe right now.",
                    Style::default().fg(theme::AMBER),
                )));
                body.push(Line::from(Span::styled(
                    "Close OpenCode completely, then check again.",
                    Style::default().fg(theme::MUTED),
                )));
            }
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "Your data has not been changed.",
                Style::default().fg(theme::TEXT),
            )));
        }
        crate::tui::opencode::Phase::Projects => {
            if let Some(notice) = state.notice() {
                body.push(Line::from(Span::styled(
                    notice.to_owned(),
                    Style::default().fg(theme::GREEN),
                )));
            }
            if let Some(analysis) = state.analysis() {
                body.push(Line::from(Span::styled(
                    "Choose which projects to clean.",
                    Style::default().fg(theme::MUTED),
                )));
                body.push(Line::from(Span::styled(
                    format!(
                        "Database {} · Freelist {} ready to reclaim · {} sessions",
                        super::guided::format_size(analysis.database_bytes),
                        super::guided::format_size(analysis.freelist_bytes),
                        super::guided::format_count(analysis.sessions_total)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
                body.push(Line::from(""));
                for (index, project) in analysis.projects.iter().enumerate().take(6) {
                    let selected = project
                        .sessions
                        .iter()
                        .filter(|session| session.eligible)
                        .all(|session| state.selected().contains(&session.id))
                        && project.eligible_sessions > 0;
                    let mark = if selected { "[x]" } else { "[ ]" };
                    let cursor = if index == state.project_cursor() {
                        ">"
                    } else {
                        " "
                    };
                    body.push(Line::from(vec![
                        Span::styled(
                            format!("{cursor} {mark} "),
                            Style::default().fg(if index == state.project_cursor() {
                                theme::ACCENT
                            } else {
                                theme::TEXT
                            }),
                        ),
                        Span::styled(
                            truncate_chars(&project.name, 30),
                            Style::default().fg(theme::TEXT),
                        ),
                    ]));
                    body.push(Line::from(Span::styled(
                        format!(
                            "    {} conversation(s) · Potential space recovery: {}",
                            super::guided::format_count(project.sessions.len()),
                            super::guided::format_size(project.potential_bytes)
                        ),
                        Style::default().fg(theme::MUTED),
                    )));
                    let blocked = project
                        .sessions
                        .iter()
                        .filter(|session| !session.eligible)
                        .count();
                    if blocked > 0 {
                        body.push(Line::from(Span::styled(
                            format!(
                                "    {} need a safety check",
                                super::guided::format_count(blocked)
                            ),
                            Style::default().fg(theme::AMBER),
                        )));
                    }
                }
                body.push(Line::from(""));
                body.push(Line::from(Span::styled(
                    format!(
                        "Selected potential recovery: {}",
                        super::guided::format_size(state.selected_bytes())
                    ),
                    Style::default()
                        .fg(theme::GREEN)
                        .add_modifier(Modifier::BOLD),
                )));
            }
        }
        crate::tui::opencode::Phase::Sessions(project_index) => {
            if let Some(project) = state
                .analysis()
                .and_then(|analysis| analysis.projects.get(*project_index))
            {
                body.push(Line::from(Span::styled(
                    project.name.clone(),
                    Style::default().fg(theme::TEXT),
                )));
                body.push(Line::from(Span::styled(
                    "Select individual conversations. Ineligible ones are kept safe.",
                    Style::default().fg(theme::MUTED),
                )));
                body.push(Line::from(""));
                let visible = usize::from(area.height.saturating_sub(10)).max(1);
                let cursor = state.session_cursor();
                let offset = cursor.saturating_sub(visible.saturating_sub(1));
                for (index, session) in project
                    .sessions
                    .iter()
                    .enumerate()
                    .skip(offset)
                    .take(visible)
                {
                    let check = if state.selected().contains(&session.id) {
                        "[x]"
                    } else {
                        "[ ]"
                    };
                    let marker = if index == cursor { ">" } else { " " };
                    let title = truncate_chars(&session.title, 40);
                    body.push(Line::from(Span::styled(
                        format!(
                            "{marker} {check} {title:<40} {}",
                            super::guided::format_size(session.potential_bytes)
                        ),
                        Style::default().fg(if session.eligible {
                            theme::TEXT
                        } else {
                            theme::MUTED
                        }),
                    )));
                    let detail = if session.eligible {
                        let children = if session.child_ids.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " · includes {} child conversation(s)",
                                super::guided::format_count(session.child_ids.len())
                            )
                        };
                        format!(
                            "    Last active: {}{children}",
                            last_active(session.last_activity_unix_ms)
                        )
                    } else {
                        "    Needs safety check — referenced by another record".to_owned()
                    };
                    body.push(Line::from(Span::styled(
                        detail,
                        Style::default().fg(theme::MUTED),
                    )));
                }
                body.push(Line::from(""));
                body.push(Line::from(Span::styled(
                    format!(
                        "Selected potential recovery: {}",
                        super::guided::format_size(state.selected_bytes())
                    ),
                    Style::default().fg(theme::GREEN),
                )));
            }
        }
        crate::tui::opencode::Phase::Review => {
            let count = state.selected().len();
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                format!(
                    "You selected {} conversation(s).",
                    super::guided::format_count(count)
                ),
                Style::default().fg(theme::TEXT),
            )));
            body.push(Line::from(Span::styled(
                format!(
                    "Potential space recovery: {}",
                    super::guided::format_size(state.selected_bytes())
                ),
                Style::default().fg(theme::GREEN),
            )));
            let child_count = state.selected_child_count();
            if child_count > 0 {
                body.push(Line::from(Span::styled(
                    format!(
                        "Includes {} child conversation(s) · {} — OpenCode removes them with their parent.",
                        super::guided::format_count(child_count),
                        super::guided::format_size(state.selected_child_bytes())
                    ),
                    Style::default().fg(theme::TEXT),
                )));
            }
            if count == 0 && state.vacuum() {
                body.push(Line::from(Span::styled(
                    "Database optimisation only — no sessions will be removed.",
                    Style::default().fg(theme::TEXT),
                )));
                if let Some(analysis) = state.analysis()
                    && analysis.freelist_bytes > 0
                {
                    body.push(Line::from(Span::styled(
                        format!(
                            "Freelist ready to reclaim: {}",
                            super::guided::format_size(analysis.freelist_bytes)
                        ),
                        Style::default().fg(theme::MUTED),
                    )));
                }
            }
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "A safety backup will be created first.",
                Style::default().fg(theme::MUTED),
            )));
            if let Some(warning) = state.backup_warning() {
                body.push(Line::from(Span::styled(
                    warning.to_owned(),
                    Style::default().fg(theme::AMBER),
                )));
            }
            body.push(Line::from(Span::styled(
                "Selected conversation data will be permanently removed from the OpenCode database.",
                Style::default().fg(theme::TEXT),
            )));
            body.push(Line::from(Span::styled(
                "This cannot be undone using CleanForge.",
                Style::default().fg(theme::AMBER),
            )));
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                format!(
                    "Optimize database after cleanup: {} (press v)",
                    if state.vacuum() { "on" } else { "off" }
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        crate::tui::opencode::Phase::Cleaning => {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "Creating the safety backup and cleaning selected conversations…",
                Style::default().fg(theme::TEXT),
            )));
            body.push(Line::from(Span::styled(
                "Please wait. Do not close CleanForge.",
                Style::default().fg(theme::MUTED),
            )));
        }
        crate::tui::opencode::Phase::Result(outcome) => {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                if outcome.completed {
                    "CLEANUP COMPLETE"
                } else {
                    "CLEANUP NEEDS A LOOK"
                },
                Style::default()
                    .fg(if outcome.completed {
                        theme::GREEN
                    } else {
                        theme::AMBER
                    })
                    .add_modifier(Modifier::BOLD),
            )));
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                format!(
                    "Conversations removed: {}",
                    super::guided::format_count(
                        outcome
                            .deleted_rows
                            .iter()
                            .find(|(table, _)| table == "session_v2")
                            .map_or(0, |(_, rows)| usize::try_from(*rows).unwrap_or(usize::MAX))
                    )
                ),
                Style::default().fg(theme::TEXT),
            )));
            body.push(Line::from(Span::styled(
                format!(
                    "Data removed from database: {}",
                    super::guided::format_size(outcome.database_reduction_bytes)
                ),
                Style::default().fg(theme::TEXT),
            )));
            let recovered = match outcome.free_space_delta_bytes.cmp(&0) {
                std::cmp::Ordering::Greater => format!(
                    "Actual storage recovered: {}",
                    super::guided::format_size(
                        u64::try_from(outcome.free_space_delta_bytes).unwrap_or(0)
                    )
                ),
                std::cmp::Ordering::Less => format!(
                    "Free space decreased by {} (measured)",
                    super::guided::format_size(outcome.free_space_delta_bytes.unsigned_abs())
                ),
                std::cmp::Ordering::Equal => {
                    "Actual storage recovered: 0 B (no measurable change)".to_owned()
                }
            };
            body.push(Line::from(Span::styled(
                recovered,
                Style::default().fg(theme::MUTED),
            )));
            for line in wrap_words(
                &format!("Backup kept: {}", outcome.backup.path),
                usize::from(area.width),
            ) {
                body.push(Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::MUTED),
                )));
            }
            body.push(Line::from(Span::styled(
                format!(
                    "Backup size: {} — restore manually while OpenCode is closed if needed.",
                    super::guided::format_size(outcome.backup.bytes)
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        crate::tui::opencode::Phase::Error(message) => {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                message.clone(),
                Style::default().fg(theme::AMBER),
            )));
            body.push(Line::from(Span::styled(
                "Nothing was changed if the safety checks did not pass.",
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    render_body(frame, body, area_with_footer(area));
    let (action, hint) = match state.phase() {
        crate::tui::opencode::Phase::Blocked(_) => {
            if state.shutdown_running() {
                ("Closing OpenCode…", "Please wait")
            } else if matches!(state.shutdown_confirm(), Some(true)) {
                ("[ Y ] Force stop OpenCode   [ N ] Cancel", "? help")
            } else if state.shutdown_confirm().is_some() {
                ("[ Y ] Close OpenCode safely   [ N ] Cancel", "? help")
            } else if !state.shutdown_targets().is_empty() {
                (
                    "[ ENTER ] Check again   [ C ] Close OpenCode safely",
                    "F force stop   ·   ESC back   ·   ? help",
                )
            } else {
                ("[ ENTER ] Check again", "ESC back   ·   ? help")
            }
        }
        crate::tui::opencode::Phase::Projects => (
            "[ ENTER ] Open project   [ R ] Review selected",
            "SPACE select   ·   A all   ·   N none   ·   V optimise database   ·   ESC back",
        ),
        crate::tui::opencode::Phase::Sessions(_) => (
            "[ ENTER ] Back to projects   [ R ] Review selected",
            "SPACE select   ·   A all   ·   N none   ·   ESC back",
        ),
        crate::tui::opencode::Phase::Review => (
            "[ ENTER ] Approve cleanup",
            "ESC cancel   ·   V optimize   ·   ? help",
        ),
        crate::tui::opencode::Phase::Result(_) | crate::tui::opencode::Phase::Error(_) => {
            ("[ ENTER ] Back to overview", "? help   ·   q quit")
        }
        _ => ("Working…", "Please wait"),
    };
    action_footer(frame, footer_rect(area), action, hint);
}

fn area_with_footer(area: Rect) -> Rect {
    Rect {
        height: area.height.saturating_sub(2),
        ..area
    }
}

fn footer_rect(area: Rect) -> Rect {
    Rect {
        y: area.y + area.height.saturating_sub(2),
        height: area.height.min(2),
        ..area
    }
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
        .filter_map(|candidate| {
            group_for_name(&candidate.category).map(super::cleanup_summary::CleanupGroup::name)
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    Some((count, primary, plan.estimated_allocated_bytes, names))
}

#[allow(clippy::too_many_lines)] // one results layout
fn render_cleanup_results(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    let summary = app.cleanup_summary();
    let empty = super::cleanup_summary::CleanupSummary::default();
    let rows = category_rows(summary.as_ref().unwrap_or(&empty));
    let safe: Vec<&CategoryRow> = rows.iter().filter(|row| row.has_safe()).collect();
    let blocked: Vec<&CategoryRow> = rows
        .iter()
        .filter(|row| row.needs_attention() && !row.has_safe())
        .collect();
    let name_width = list_name_width(width);
    let safe_bytes = summary.as_ref().map_or(0, |summary| summary.safe_bytes);
    let mut body: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            "CLEANUP SUMMARY",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "Potential space recovery (estimate)",
            Style::default().fg(theme::MUTED),
        )),
        Line::from(Span::styled(
            super::guided::format_size(safe_bytes),
            Style::default()
                .fg(theme::GREEN)
                .add_modifier(Modifier::BOLD),
        )),
        rule_line(width),
        Line::from(Span::styled(
            "READY TO REVIEW",
            Style::default().fg(theme::GREEN),
        )),
    ];
    if safe.is_empty() {
        body.push(Line::from(Span::styled(
            "No safe cleanup found.",
            Style::default().fg(theme::MUTED),
        )));
    } else {
        for row in &safe {
            let mut spans = vec![
                Span::styled(
                    format!("{:<name_width$}", truncate_chars(row.name, name_width)),
                    Style::default().fg(theme::TEXT),
                ),
                Span::raw("  "),
                Span::styled(
                    super::guided::format_size(row.safe_bytes),
                    Style::default().fg(theme::TEXT),
                ),
            ];
            if row.needs_attention() && width >= 60 {
                spans.push(Span::styled(
                    format!(
                        "  ·  {}",
                        checking_phrase(row.review_items + row.protected_items)
                    ),
                    Style::default().fg(theme::AMBER),
                ));
            }
            body.push(Line::from(spans));
            if row.needs_attention() && width < 60 {
                body.push(Line::from(Span::styled(
                    format!(
                        "  {}",
                        checking_phrase(row.review_items + row.protected_items)
                    ),
                    Style::default().fg(theme::AMBER),
                )));
            }
        }
    }
    body.push(rule_line(width));
    body.push(Line::from(Span::styled(
        "CANNOT CLEAN YET",
        Style::default().fg(theme::AMBER),
    )));
    if blocked.is_empty() {
        body.push(Line::from(Span::styled(
            "No other items are blocked.",
            Style::default().fg(theme::MUTED),
        )));
    } else {
        for row in &blocked {
            let (label, color) = attention_label(app, row, width);
            body.push(Line::from(vec![
                Span::styled(
                    format!("{:<name_width$}", truncate_chars(row.name, name_width)),
                    Style::default().fg(theme::TEXT),
                ),
                Span::raw("  "),
                Span::styled(label, Style::default().fg(color)),
            ]));
        }
        if blocked.iter().any(|row| row.review_items > 0) {
            body.push(Line::from(Span::styled(
                "Needs-review items: press Enter, then x to approve.",
                Style::default().fg(theme::MUTED),
            )));
        }
        if app.opencode_maintenance_available() {
            body.push(Line::from(Span::styled(
                "OpenCode database: press o to optimize / review sessions.",
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    render_body(frame, body, area_with_footer(area));
    let has_review = blocked.iter().any(|row| row.review_items > 0);
    let (action, hint) = if safe.is_empty() && has_review {
        (
            "[ ENTER ] Review needs-review items",
            "o OpenCode · d why · R rescan · ? help · q quit",
        )
    } else if safe.is_empty() {
        (
            "[ R ] Scan again",
            "d why this is here   ·   ? help   ·   q quit",
        )
    } else {
        (
            "[ ENTER ] Review safe items",
            if width < 60 {
                "R rescan · d why · ? help"
            } else {
                "O opencode   ·   R rescan   ·   d why this is here   ·   ? help   ·   q quit"
            },
        )
    };
    action_footer(frame, footer_rect(area), action, hint);
}

#[allow(clippy::too_many_lines)] // one review layout
/// Small category glyph for selection rows (protected rows use the
/// lock in the checkbox slot instead of a second icon).
fn row_icon(name: &str, protected_slot: bool) -> &'static str {
    if protected_slot {
        return "";
    }
    match name {
        "Claude Code" => "✦",
        "Temporary files" => "◐",
        "npm / Node.js" => "▦",
        "Python caches" => "⬣",
        _ => "◆",
    }
}

#[allow(clippy::too_many_lines)] // one selection layout: header, box, eligible and excluded sections
fn render_cleanup_review(frame: &mut Frame<'_>, app: &App, area: Rect) {
    if app.plan().is_executing() || app.plan().status().is_running() {
        render_cleaning(frame, app, area);
        return;
    }
    if app.plan().is_confirming() {
        render_clean_confirmation(frame, app, area);
        return;
    }
    // Full-width layout with a readable cap: the selection summary box
    // and category rows use the available width on wide terminals and
    // stack on narrow ones. The footer is always pinned visible.
    let margin = 2.min(area.width);
    let inner = Rect {
        x: area.x + margin,
        y: area.y,
        width: area.width.saturating_sub(margin * 2).clamp(1, 160),
        height: area.height,
    };
    let width = inner.width;
    let summary = app.cleanup_summary();
    let empty = super::cleanup_summary::CleanupSummary::default();
    let rows = category_rows(summary.as_ref().unwrap_or(&empty));
    let safe_bytes = summary.as_ref().map_or(0, |summary| summary.safe_bytes);
    let (selected_bytes, selected_items) = app.selected_totals();
    let scanned = summary.is_some();
    let name_width = list_name_width(width);

    let brand = "CLEANFORGE";
    let tag = "CLEANUP REVIEW";
    let header_pad = usize::from(width)
        .saturating_sub(brand.len() + tag.len())
        .max(1);
    let mut body: Vec<Line<'static>> = vec![
        Line::from(vec![
            Span::styled(
                brand.to_owned(),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" ".repeat(header_pad)),
            Span::styled(tag.to_owned(), Style::default().fg(theme::MUTED)),
        ]),
        Line::from(Span::styled(
            "REVIEW WHAT WILL BE CLEANED",
            Style::default()
                .fg(theme::TEXT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "SAFE TO CLEAN is included with space. NEEDS REVIEW needs x approval.",
            Style::default().fg(theme::MUTED),
        )),
        {
            let found = summary.as_ref().map_or(0, |summary| {
                summary
                    .safe_bytes
                    .saturating_add(summary.review_bytes)
                    .saturating_add(summary.protected_bytes)
            });
            Line::from(Span::styled(
                format!(
                    "Found {} · ready {} · needs review {} · kept safe {}",
                    super::guided::format_size(found),
                    super::guided::format_size(safe_bytes),
                    super::guided::format_size(
                        summary.as_ref().map_or(0, |summary| summary.review_bytes)
                    ),
                    super::guided::format_size(
                        summary
                            .as_ref()
                            .map_or(0, |summary| summary.protected_bytes)
                    )
                ),
                Style::default().fg(theme::MUTED),
            ))
        },
    ];

    // Recovery summary box: planner totals only, updates immediately
    // with selection state.
    // Boxes span the content column (itself capped at 160 cols) so
    // wide terminals are actually used instead of stopping mid-screen.
    let box_width = usize::from(width).max(20);
    let box_line = |left: &str, right: &str, style: Style| -> Line<'static> {
        let inner_w = box_width.saturating_sub(4);
        let text = format!("{left}{right}");
        let pad = inner_w.saturating_sub(text.chars().count());
        Line::from(Span::styled(
            format!("│  {text}{}│", " ".repeat(pad)),
            style,
        ))
    };
    let edge = |left: char, fill: char, right: char| -> Line<'static> {
        Line::from(Span::styled(
            format!(
                "{left}{}{right}",
                fill.to_string().repeat(box_width.saturating_sub(2))
            ),
            Style::default().fg(theme::BORDER),
        ))
    };
    let title_fill = box_width.saturating_sub(2 + "─ YOUR SELECTION ".len());
    body.push(Line::from(Span::styled(
        format!("┌─ YOUR SELECTION {}┐", "─".repeat(title_fill)),
        Style::default().fg(theme::BORDER),
    )));
    body.push(box_line(
        &format!(
            "{} — estimated recovery",
            super::guided::format_size(selected_bytes)
        ),
        "",
        Style::default()
            .fg(if selected_items > 0 {
                theme::GREEN
            } else {
                theme::MUTED
            })
            .add_modifier(Modifier::BOLD),
    ));
    let selected_line = if selected_items > 0 {
        format!(
            "{} item(s) selected · Nothing has been removed yet",
            super::guided::format_count(selected_items)
        )
    } else {
        "Nothing selected yet".to_owned()
    };
    body.push(box_line(
        &selected_line,
        "",
        Style::default().fg(theme::MUTED),
    ));
    if safe_bytes > selected_bytes {
        body.push(box_line(
            &format!(
                "Safe to clean now: {}",
                super::guided::format_size(safe_bytes)
            ),
            "",
            Style::default().fg(theme::MUTED),
        ));
    }
    body.push(edge('└', '─', '┘'));

    let mut row_starts: Vec<usize> = Vec::new();
    let eligible: Vec<&CategoryRow> = rows.iter().filter(|row| row.has_safe()).collect();
    let excluded: Vec<(usize, &CategoryRow)> = rows
        .iter()
        .enumerate()
        .filter(|(_index, row)| !row.has_safe())
        .collect();

    body.push(Line::from(Span::styled(
        "ITEMS TO CLEAN",
        Style::default()
            .fg(theme::TEXT)
            .add_modifier(Modifier::BOLD),
    )));
    if eligible.is_empty() {
        body.push(Line::from(Span::styled(
            "  No safe items right now.",
            Style::default().fg(theme::MUTED),
        )));
    }
    for row in &eligible {
        let index = rows
            .iter()
            .position(|candidate| candidate.name == row.name)
            .unwrap_or(0);
        row_starts.push(body.len());
        let cursor = index == app.review_cursor();
        let prefix = if cursor { ">" } else { " " };
        let selected = row
            .groups
            .iter()
            .any(|group| app.selected_groups().contains(group));
        let check = if selected { "[✓]" } else { "[ ]" };
        body.push(Line::from(vec![
            Span::styled(
                format!("{prefix} {check} "),
                Style::default().fg(if cursor {
                    theme::ACCENT
                } else if selected {
                    theme::GREEN
                } else {
                    theme::TEXT
                }),
            ),
            Span::styled(
                format!(
                    "{} {:<name_width$}",
                    row_icon(row.name, false),
                    truncate_chars(row.name, name_width.saturating_sub(2))
                ),
                Style::default().fg(theme::TEXT).add_modifier(if selected {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
            ),
            Span::raw("  "),
            Span::styled(
                super::guided::format_size(row.safe_bytes),
                Style::default()
                    .fg(if selected { theme::GREEN } else { theme::TEXT })
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        let status_spans = vec![Span::styled(
            "  SAFE TO CLEAN",
            Style::default().fg(theme::GREEN),
        )];
        body.push(Line::from(status_spans));
        let mut detail_spans = vec![Span::styled(
            format!(
                "  {} eligible item(s)",
                super::guided::format_count(row.safe_items)
            ),
            Style::default().fg(theme::MUTED),
        )];
        if row.protected_items > 0 {
            detail_spans.push(Span::styled(
                format!(
                    " · {} kept safe",
                    super::guided::format_count(row.protected_items)
                ),
                Style::default().fg(theme::MUTED),
            ));
        }
        if row.review_items > 0 {
            let approved = app.row_review_approved(index);
            detail_spans.push(Span::styled(
                if approved {
                    format!(
                        " · {} review incl. (x undo)",
                        super::guided::format_count(row.review_items)
                    )
                } else {
                    format!(
                        " · {} review (x)",
                        super::guided::format_count(row.review_items)
                    )
                },
                Style::default().fg(theme::AMBER),
            ));
        }
        body.push(Line::from(detail_spans));
    }

    body.push(Line::from(Span::styled(
        "ITEMS NOT INCLUDED",
        Style::default()
            .fg(theme::TEXT)
            .add_modifier(Modifier::BOLD),
    )));
    if !excluded.is_empty() {
        body.push(edge('┌', '─', '┐'));
    }
    for (position, (index, row)) in excluded.iter().enumerate() {
        row_starts.push(body.len());
        let cursor = *index == app.review_cursor();
        let prefix = if cursor { ">" } else { " " };
        let review_approved = app.row_review_approved(*index);
        let (icon, name_color) = if review_approved {
            ("[✓]", theme::AMBER)
        } else if row.protected_items > 0 && row.review_items == 0 {
            ("[🔒]", theme::MUTED)
        } else if row.review_items > 0 {
            ("[ ]", theme::AMBER)
        } else if row.protected_items > 0 {
            ("[🔒]", theme::MUTED)
        } else {
            ("[ ]", theme::MUTED)
        };
        body.push(Line::from(vec![
            Span::styled(
                format!("{prefix} {icon} "),
                Style::default().fg(if cursor { theme::ACCENT } else { theme::MUTED }),
            ),
            Span::styled(
                format!(
                    "{} {:<name_width$}",
                    row_icon(row.name, true),
                    truncate_chars(row.name, name_width.saturating_sub(2))
                ),
                Style::default().fg(name_color),
            ),
        ]));
        // Plain-language reason line(s). OpenCode running gets the
        // two-line explanation; other states use the shared label.
        let running = row.name == "OpenCode"
            && app
                .opencode_status()
                .blocked()
                .is_some_and(|blocked| blocked == crate::tui::app::OpenCodeBlocked::ProcessRunning);
        if running {
            body.push(Line::from(Span::styled(
                "  OpenCode is running",
                Style::default().fg(theme::AMBER),
            )));
            body.push(Line::from(Span::styled(
                "  Kept safe — close OpenCode before reviewing its cleanup options.",
                Style::default().fg(theme::MUTED),
            )));
        } else if row.needs_attention() {
            let (label, color) = attention_label(app, row, width);
            let mut spans = vec![Span::styled("  ".to_owned(), Style::default().fg(color))];
            spans.push(Span::styled(
                format!(
                    "{} · {}",
                    if row.protected_items > 0 && row.review_items == 0 {
                        "KEPT SAFE"
                    } else {
                        "NEEDS CHECKING"
                    },
                    label
                ),
                Style::default().fg(color),
            ));
            if row.review_items > 0 {
                spans.push(Span::styled(
                    format!(
                        " · {} {} (x)",
                        super::guided::format_size(row.review_bytes),
                        if review_approved {
                            "included"
                        } else {
                            "needs review"
                        }
                    ),
                    Style::default().fg(theme::AMBER),
                ));
            }
            body.push(Line::from(spans));
        } else {
            body.push(Line::from(Span::styled(
                format!(
                    "  {}",
                    if scanned {
                        "NO ITEMS FOUND"
                    } else {
                        "NOT SCANNED"
                    }
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        if row.name == "OpenCode" && !running {
            body.push(Line::from(Span::styled(
                "  Press o to review OpenCode sessions & database",
                Style::default().fg(theme::ACCENT),
            )));
        }
        if position + 1 < excluded.len() {
            body.push(edge('├', '─', '┤'));
        }
    }
    if !excluded.is_empty() {
        body.push(edge('└', '─', '┘'));
    }

    if let Some(error) = app.plan().error() {
        body.push(Line::from(Span::styled(
            "Cleanup could not be prepared.",
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            error.to_owned(),
            Style::default().fg(theme::MUTED),
        )));
    }
    if let Some(notice) = app.notice() {
        body.push(Line::from(Span::styled(
            notice.to_owned(),
            Style::default().fg(theme::AMBER),
        )));
    }

    // Bounded scrolling: keep the cursor row visible without ever
    // scrolling the header away unless the cursor moves below the fold.
    let visible = area_with_footer(inner).height;
    let cursor_line = row_starts.get(app.review_cursor()).copied().unwrap_or(0);
    let max_offset = body.len().saturating_sub(usize::from(visible));
    let offset = if cursor_line + 2 > usize::from(visible) {
        (cursor_line + 2).saturating_sub(usize::from(visible))
    } else {
        0
    }
    .min(max_offset);
    let scroll = u16::try_from(offset).unwrap_or(u16::MAX);
    frame.render_widget(
        ratatui::widgets::Paragraph::new(body)
            .wrap(ratatui::widgets::Wrap { trim: false })
            .scroll((scroll, 0)),
        area_with_footer(inner),
    );
    let (action, hint) = if selected_items == 0 {
        (
            "Select an item: space safe · x needs review",
            if width < 60 {
                "j/k · space · x review · esc"
            } else {
                "↑↓/j/k move · space safe · x needs review · enter · esc back"
            },
        )
    } else {
        (
            "[ ENTER ] Review & Continue",
            if width < 60 {
                "j/k · space · x review · esc"
            } else {
                "↑↓/j/k move · space safe · x needs review · enter · esc back"
            },
        )
    };
    action_footer(frame, footer_rect(inner), action, hint);
}

fn render_cleaning(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    let planned = app
        .plan()
        .plan()
        .map_or_else(|| app.selected_totals().1, |plan| plan.candidates.len());
    let started = match app.plan().status() {
        ScanStatus::Running { started } => Some(*started),
        _ => None,
    };
    let mut body: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            "CLEANING YOUR DISK",
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            if app.plan().is_executing() {
                "Moving safe items to safety storage…"
            } else {
                "Preparing the cleanup list…"
            },
            Style::default().fg(theme::TEXT),
        )),
        Line::from(""),
    ];
    let cells = usize::from(width).max(4);
    let glyphs = super::guided::BarGlyphs::current();
    let mut bar = vec![glyphs.free; cells];
    if let Some(started) = started {
        let block = 3.min(cells);
        let position =
            usize::try_from(started.elapsed().as_millis() / 120).unwrap_or(0) % (cells - block + 1);
        for cell in bar.iter_mut().skip(position).take(block) {
            *cell = glyphs.safe;
        }
    }
    body.push(Line::from(Span::styled(
        bar.into_iter().collect::<String>(),
        Style::default().fg(theme::GREEN),
    )));
    body.push(Line::from(Span::styled(
        format!("Items planned: {}", super::guided::format_count(planned)),
        Style::default().fg(theme::TEXT),
    )));
    body.push(Line::from(Span::styled(
        "Please wait…",
        Style::default().fg(theme::MUTED),
    )));
    render_body(frame, body, area_with_footer(area));
    action_footer(
        frame,
        footer_rect(area),
        "Working…",
        "c cancel at the next safe boundary   ·   ? help",
    );
}

#[allow(clippy::too_many_lines)] // one confirmation layout
fn render_clean_confirmation(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    let mut body: Vec<Line<'static>> = Vec::new();
    if let Some((count, primary, _allocated, names)) = plan_scope(app) {
        body.push(Line::from(Span::styled(
            "READY TO CLEAN".to_owned(),
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "You selected {} {}.",
                super::guided::format_count(count),
                if count == 1 { "item" } else { "items" }
            ),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            format!("Size to clean: {}", super::guided::format_size(primary)),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            "Execution will revalidate each item. Items that changed may be skipped for safety.",
            Style::default().fg(theme::MUTED),
        )));
        let remeasured = app.plan().warnings().len();
        if remeasured > 0 {
            body.push(Line::from(Span::styled(
                format!(
                    "{} item(s) were re-measured; the earlier number came from a \
                     partial scan. The planned figure is the re-measured size.",
                    super::guided::format_count(remeasured)
                ),
                Style::default().fg(theme::AMBER),
            )));
        }
        body.push(Line::from(""));
        for line in wrap_words(
            "Nothing is deleted. Items move to safety storage and can be restored.",
            usize::from(width),
        ) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::MUTED),
            )));
        }
        if !names.is_empty() {
            for line in wrap_words(
                &format!("Includes: {}", names.join(", ")),
                usize::from(width),
            ) {
                body.push(Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        if let Some(plan) = app.plan().plan() {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "Items to clean:",
                Style::default().fg(theme::TEXT),
            )));
            for candidate in plan.candidates.iter().take(6) {
                body.push(Line::from(Span::styled(
                    format!(
                        "· {} · {}",
                        super::guided::friendly_location(std::path::Path::new(&candidate.path)),
                        super::guided::format_size(crate::core::scan::primary_bytes(
                            candidate.reclaimable_apparent_size(),
                            candidate.allocated_size
                        ))
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if plan.candidates.len() > 6 {
                body.push(Line::from(Span::styled(
                    format!(
                        "· and {} more",
                        super::guided::format_count(plan.candidates.len() - 6)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        if app.plan().excluded() > 0 {
            body.push(Line::from(Span::styled(
                format!(
                    "{} item(s) were left alone for safety ({} at scan time):",
                    super::guided::format_count(app.plan().excluded()),
                    super::guided::format_size(app.plan().excluded_bytes())
                ),
                Style::default().fg(theme::AMBER),
            )));
            for reason in app.plan().excluded_summary().iter().take(4) {
                body.push(Line::from(Span::styled(
                    format!("  · {reason}"),
                    Style::default().fg(theme::BLUE_GREY),
                )));
            }
            if app.plan().excluded_summary().len() > 4 {
                body.push(Line::from(Span::styled(
                    format!(
                        "  · and {} more reason(s)",
                        super::guided::format_count(app.plan().excluded_summary().len() - 4)
                    ),
                    Style::default().fg(theme::BLUE_GREY),
                )));
            }
        }
        body.push(Line::from(""));
        for line in wrap_words(
            "This is the exact approved scope. Confirm only if you agree.",
            usize::from(width),
        ) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::TEXT),
            )));
        }
    }
    render_body(frame, body, area_with_footer(area));
    action_footer(
        frame,
        footer_rect(area),
        if width < 60 {
            "[Y] Yes   [N] No"
        } else {
            "[ Y ] Yes, clean selected     [ N ] No"
        },
        "? help",
    );
}

#[allow(clippy::too_many_lines)] // one recovery layout
fn render_recovery_summary(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width;
    if let Some(failure) = app.plan_failure() {
        let mut body: Vec<Line<'static>> = vec![Line::from(Span::styled(
            "NOTHING COULD BE CLEANED",
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        ))];
        body.push(Line::from(""));
        for line in wrap_words(&failure.message, usize::from(width)) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::TEXT),
            )));
        }
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            format!(
                "Selected at scan time: {} · Planner accepted: 0 B",
                super::guided::format_size(failure.selected_bytes)
            ),
            Style::default().fg(theme::TEXT),
        )));
        if failure.excluded_bytes > 0 {
            body.push(Line::from(Span::styled(
                format!(
                    "Left alone: {} at scan time — these were not cleaned:",
                    super::guided::format_size(failure.excluded_bytes)
                ),
                Style::default().fg(theme::AMBER),
            )));
        }
        // Per-candidate evidence: the reason each selected item was
        // refused, with a technical path view on `d`.
        for (path, reason, bytes) in failure.items.iter().take(8) {
            let size = if *bytes > 0 {
                format!(" · {}", super::guided::format_size(*bytes))
            } else {
                String::new()
            };
            let shown = if app.plan_failure_paths() {
                path.clone()
            } else {
                super::guided::friendly_location(std::path::Path::new(path)).to_owned()
            };
            body.push(Line::from(Span::styled(
                format!("· {shown}{size} — {reason}"),
                Style::default().fg(theme::MUTED),
            )));
        }
        if failure.items.len() > 8 {
            body.push(Line::from(Span::styled(
                format!(
                    "· and {} more — press d for paths",
                    super::guided::format_count(failure.items.len() - 8)
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            "Your selection is kept. Going back lets you change it, \
             or scan again to re-measure.",
            Style::default().fg(theme::MUTED),
        )));
        render_body(frame, body, area_with_footer(area));
        action_footer(
            frame,
            footer_rect(area),
            "[ ENTER ] Back to review",
            if width < 60 {
                "R scan again · esc review"
            } else {
                "ENTER/ESC back to review (selection kept) · R scan again"
            },
        );
        return;
    }
    let outcome = app.plan().outcome();
    let error = app.plan().error();
    let mut body: Vec<Line<'static>> = Vec::new();
    if outcome.is_none() && error.is_none() {
        body.push(Line::from(Span::styled(
            "NO CLEANUP RESULT",
            Style::default().fg(theme::MUTED),
        )));
        body.push(Line::from(Span::styled(
            "Run a cleanup first.",
            Style::default().fg(theme::TEXT),
        )));
        render_body(frame, body, area_with_footer(area));
        action_footer(
            frame,
            footer_rect(area),
            "[ ENTER ] Back to overview",
            "? help   ·   q quit",
        );
        return;
    }
    if let Some(outcome) = outcome {
        let report = &outcome.report;
        let moved = report.quarantined();
        let skipped = report
            .operations
            .iter()
            .filter(|operation| {
                matches!(
                    operation.status,
                    crate::executor::OperationStatus::Skipped { .. }
                )
            })
            .count();
        let attention = report
            .operations
            .iter()
            .filter(|operation| {
                matches!(
                    operation.status,
                    crate::executor::OperationStatus::Failed { .. }
                        | crate::executor::OperationStatus::RecoveryRequired { .. }
                )
            })
            .count();
        let zero_move = moved == 0 && !report.operations.is_empty();
        let needs_look = error.is_some() || attention > 0 || zero_move;
        body.push(Line::from(Span::styled(
            if zero_move {
                "NOTHING WAS MOVED"
            } else if needs_look {
                "CLEANUP NEEDS A LOOK"
            } else {
                "CLEANUP COMPLETE"
            },
            Style::default()
                .fg(if needs_look {
                    theme::AMBER
                } else {
                    theme::GREEN
                })
                .add_modifier(Modifier::BOLD),
        )));
        if zero_move {
            body.push(Line::from(Span::styled(
                "Every selected item was refused by the execution safety check, so no bytes \
                 moved and no disk space changed.",
                Style::default().fg(theme::TEXT),
            )));
        }
        // Accounting, in plain words: what moved to safety is not the
        // same as what the disk actually regained. The moved amount is
        // the quarantined total; the recovered line is only ever the
        // measured before/after free-space change (or not measured).
        let quarantined = crate::core::scan::primary_bytes(
            report.quarantined_apparent_bytes,
            report.quarantined_allocated_bytes,
        );
        if zero_move {
            body.push(Line::from(Span::styled(
                "Nothing was quarantined — no bytes moved.",
                Style::default().fg(theme::AMBER),
            )));
        } else {
            body.push(Line::from(Span::styled(
                format!(
                    "{} moved to safety",
                    super::guided::format_size(quarantined)
                ),
                Style::default()
                    .fg(theme::GREEN)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        let change = match outcome.free_delta() {
            Some(0) => "0 B measured".to_owned(),
            Some(delta) if delta > 0 => format!(
                "+{} measured",
                super::guided::format_size(u64::try_from(delta).unwrap_or(0))
            ),
            Some(delta) => format!(
                "decreased by {} (measured)",
                super::guided::format_size(delta.unsigned_abs())
            ),
            None => "not measured".to_owned(),
        };
        body.push(Line::from(Span::styled(
            format!("Not reclaimed by moving · free-space change: {change}"),
            Style::default().fg(theme::MUTED),
        )));
        let summary_line = if zero_move {
            "No files were moved. Your selection is unchanged; scan again to re-measure."
        } else {
            "Your files were moved to safety. Disk space has not been \
             permanently reclaimed yet."
        };
        for line in wrap_words(summary_line, usize::from(width)) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::MUTED),
            )));
        }
        body.push(rule_line(width));
        body.push(Line::from(Span::styled(
            format!("Items removed: {}", super::guided::format_count(moved)),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            format!("Items skipped: {}", super::guided::format_count(skipped)),
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "Items needing attention: {}",
                super::guided::format_count(attention)
            ),
            Style::default().fg(if attention > 0 {
                theme::AMBER
            } else {
                theme::TEXT
            }),
        )));
        if let (Some(usage), Some(before), Some(after)) =
            (current_disk(app), outcome.free_before, outcome.free_after)
        {
            let total = usage.total_bytes;
            body.push(Line::from(Span::styled(
                format!(
                    "Storage before: {} used",
                    super::guided::format_size(total.saturating_sub(before))
                ),
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(Span::styled(
                format!(
                    "Storage after: {} used",
                    super::guided::format_size(total.saturating_sub(after))
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        // Why anything was left alone — bounded, plain language. This
        // is where a smaller-than-estimate result is explained.
        let left_alone: Vec<&crate::executor::OperationOutcome> = report
            .operations
            .iter()
            .filter(|operation| {
                matches!(
                    operation.status,
                    crate::executor::OperationStatus::Skipped { .. }
                        | crate::executor::OperationStatus::Failed { .. }
                        | crate::executor::OperationStatus::RecoveryRequired { .. }
                )
            })
            .collect();
        if !left_alone.is_empty() {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "Left alone:",
                Style::default().fg(theme::AMBER),
            )));
            for operation in left_alone.iter().take(5) {
                let reason = match &operation.status {
                    crate::executor::OperationStatus::Skipped { reason }
                    | crate::executor::OperationStatus::Failed { reason }
                    | crate::executor::OperationStatus::RecoveryRequired { reason, .. } => {
                        plain_skip_reason(reason)
                    }
                    crate::executor::OperationStatus::Quarantined { .. } => String::new(),
                };
                body.push(Line::from(Span::styled(
                    format!(
                        "· {} — {}",
                        super::guided::friendly_location(&operation.path),
                        truncate_chars(&reason, 72)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if left_alone.len() > 5 {
                body.push(Line::from(Span::styled(
                    format!(
                        "· and {} more",
                        super::guided::format_count(left_alone.len() - 5)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        if app.outcome_details() {
            body.push(Line::from(""));
            body.push(Line::from(Span::styled(
                "EXECUTION DETAILS",
                Style::default().fg(theme::ACCENT),
            )));
            for operation in report.operations.iter().take(8) {
                let state = matches!(
                    operation.status,
                    crate::executor::OperationStatus::Quarantined { .. }
                )
                .then_some("moved")
                .unwrap_or("not moved");
                let plan_fp = operation
                    .detail
                    .plan_fingerprint
                    .as_deref()
                    .map_or("-", |fp| fp.get(..12).unwrap_or(fp));
                let exec_fp = operation
                    .detail
                    .executor_fingerprint
                    .as_deref()
                    .map_or("-", |fp| fp.get(..12).unwrap_or(fp));
                body.push(Line::from(Span::styled(
                    format!(
                        "· {} · {} · planned {} · plan {} · exec {} · {}",
                        super::guided::friendly_location(&operation.path),
                        state,
                        super::guided::format_size(operation.detail.planned_bytes),
                        plan_fp,
                        exec_fp,
                        operation.detail.reason_code.as_deref().unwrap_or("ok")
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
    } else if let Some(error) = error {
        body.push(Line::from(Span::styled(
            "CLEANUP NEEDS A LOOK",
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        )));
        for line in wrap_words(super::guided::CLEANUP_INCOMPLETE, usize::from(width)) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::TEXT),
            )));
        }
        let _ = error;
    }
    render_body(frame, body, area_with_footer(area));
    let has_moved = outcome.is_some_and(|outcome| outcome.report.quarantined() > 0);
    if outcome.is_some_and(|outcome| {
        outcome.report.quarantined() == 0 && !outcome.report.operations.is_empty()
    }) {
        action_footer(
            frame,
            footer_rect(area),
            "[ ENTER ] Back to review",
            "R scan again   ·   d execution details   ·   ? help",
        );
        return;
    }
    let (action, hint) = if has_moved {
        (
            "[ ENTER ] Permanently free disk space",
            if width < 60 {
                "R holding area · S scan · esc overview"
            } else {
                "ENTER/F free space permanently · R holding area · S scan again · esc overview"
            },
        )
    } else {
        (
            "[ ENTER ] Back to overview",
            if width < 60 {
                "R holding area   ·   S scan   ·   ? help"
            } else {
                "R holding area   ·   S scan again   ·   d why this is here   ·   ? help"
            },
        )
    };
    action_footer(frame, footer_rect(area), action, hint);
}

/// Plain-language explanation for a purge request that could not start.
fn plain_purge_error(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("permissions")
        || lower.contains("owner uid")
        || lower.contains("metadata refused")
        || lower.contains("metadata directory")
        || lower.contains("lock_error")
    {
        "CleanForge blocked this action because quarantine metadata has an ownership or permission problem. Nothing was changed. Run `cleanforge quarantine permissions` to inspect; correct ownership/mode manually after review. CleanForge will not change permissions automatically."
    } else if lower.contains("reservation") || lower.contains("reserved by") {
        "Another session holds a durable reservation for the selected item(s). Nothing was changed. Inspect the reservation; only the owning session can execute, cancel or release it, or an operator can perform explicit recovery review."
    } else if lower.contains("approval") || lower.contains("select") {
        "The selection changed before removal started; nothing was removed."
    } else if lower.contains("manifest") || lower.contains("corrupt") {
        "The holding list could not be read; nothing was removed."
    } else if lower.contains("lock") || lower.contains("busy") {
        "CleanForge is busy in another session. The requested action was not executed and no data was changed by this request. Inspect current state or retry after the other session finishes."
    } else if lower.contains("conflict")
        || lower.contains("approval snapshot")
        || lower.contains("stale")
    {
        "The approval no longer matches current quarantine state; nothing was changed. Inspect again and approve anew."
    } else {
        "Open details for technical information."
    }
}

/// Plain-language per-item refusal reason for permanent removal.
fn plain_purge_failure(reason: &str) -> String {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("size changed") {
        "its stored size no longer matches the record, so it was left untouched".to_owned()
    } else if lower.contains("missing or unreadable") {
        "its stored file is missing or unreadable".to_owned()
    } else if lower.contains("identity changed") || lower.contains("identity no longer matches") {
        "the stored object is not the one that was moved into quarantine".to_owned()
    } else if lower.contains("is a symlink") {
        "the stored item is a link, not a normal file".to_owned()
    } else if lower.contains("type no longer matches") {
        "its stored type no longer matches the record".to_owned()
    } else if lower.contains("not held") || lower.contains("no longer in the holding manifest") {
        "it is no longer held in the holding area".to_owned()
    } else if lower.contains("could not record removal intent") {
        "the holding list could not be updated, so nothing was deleted".to_owned()
    } else if lower.contains("not attempted because the holding list") {
        "not attempted because the holding list could not be updated after another removal"
            .to_owned()
    } else if lower.contains("holding list could not be updated") {
        "its files were deleted but the holding list could not be updated".to_owned()
    } else if lower.contains("holding record could not be restored") {
        "nothing was deleted, but the holding record needs recovery inspection".to_owned()
    } else if lower.contains("cannot measure the stored item") {
        "it could not be measured before deletion, so it was left untouched".to_owned()
    } else if lower.contains("cannot pin") || lower.contains("cannot anchor") {
        "the holding area could not be safely addressed".to_owned()
    } else if lower.contains("permanent removal in progress") {
        "removal was interrupted; automatic recovery will not delete or retry".to_owned()
    } else if lower.contains("partial deletion") || lower.contains("directory changed during") {
        "some stored files may already be gone; the rest were kept for recovery".to_owned()
    } else if lower.contains("still exists after deletion") {
        "the stored files are still present; the holding record was kept".to_owned()
    } else if lower.contains("could not delete") {
        "the system refused to delete it".to_owned()
    } else if lower.contains("payload path") {
        "its stored location does not match the holding area".to_owned()
    } else {
        reason.chars().take(90).collect()
    }
}

/// Plain-language label for an executor skip/failure reason.
fn plain_skip_reason(reason: &str) -> String {
    if reason.contains("changed since planning") {
        "changed after you confirmed".to_owned()
    } else if reason.contains("different filesystems") {
        "on another filesystem than the safety storage".to_owned()
    } else if reason.contains("changed") {
        "changed since the scan".to_owned()
    } else if reason.contains("no longer exists") {
        "no longer there".to_owned()
    } else if reason.contains("symlink") {
        "became a link".to_owned()
    } else {
        reason.to_owned()
    }
}

/// Home-relative display for a technical path (e.g. `~/…/payloads`).
fn friendly_path_display(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && let Some(rest) = text.strip_prefix(&home)
    {
        return format!("~{rest}");
    }
    text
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
    let width = area.width;
    let compact = area.height <= 16;
    let header_height = if compact {
        3
    } else if app.quarantine_location().is_some() {
        5
    } else {
        3
    };
    let chunks = Layout::vertical([
        Constraint::Length(header_height),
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
    let selected = if app.quarantine().is_confirming_purge() {
        app.quarantine().pending_purge_ids().clone()
    } else {
        app.quarantine().selected_ids().clone()
    };
    let selected_items: Vec<&&crate::quarantine::OperationRecord> = held
        .iter()
        .filter(|operation| selected.contains(&operation.operation_id))
        .collect();
    let selected_bytes = selected_items.iter().fold(0_u64, |total, operation| {
        total.saturating_add(crate::core::scan::primary_bytes(
            operation.actual_bytes.unwrap_or(operation.expected_bytes),
            operation.actual_allocated_bytes,
        ))
    });
    let mut header_lines: Vec<Line<'static>> = vec![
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
                    "{} item(s) · {} occupied — restorable or removable",
                    super::guided::format_count(count),
                    super::guided::format_size(bytes)
                )
            },
            Style::default().fg(theme::MUTED),
        )),
        Line::from(Span::styled(
            format!(
                "Selected: {} item(s) · {}",
                super::guided::format_count(selected_items.len()),
                super::guided::format_size(selected_bytes)
            ),
            Style::default().fg(theme::TEXT),
        )),
    ];
    if !compact && let Some((path, same_fs)) = app.quarantine_location() {
        header_lines.push(Line::from(Span::styled(
            format!(
                "Safety storage: {} — {}",
                friendly_path_display(path),
                if *same_fs {
                    "same storage as your files, so it still uses disk space"
                } else {
                    "on another drive than your files"
                }
            ),
            Style::default().fg(theme::MUTED),
        )));
        header_lines.push(Line::from(Span::styled(
            format!(
                "{} held here counts as disk usage until you permanently free it.",
                super::guided::format_size(bytes)
            ),
            Style::default().fg(theme::MUTED),
        )));
    }
    frame.render_widget(Paragraph::new(header_lines), chunks[0]);

    let mut body: Vec<Line<'static>> = Vec::new();
    if let Some(notice) = app.notice() {
        body.push(Line::from(Span::styled(
            notice.to_owned(),
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(""));
    }
    if let Some(error) = app.quarantine().error() {
        let text: String = match app.quarantine().error_context() {
            Some(crate::tui::cleanup::ActionError::Purge) => format!(
                "Permanent removal could not start. {}",
                plain_purge_error(error)
            ),
            Some(crate::tui::cleanup::ActionError::Recover) => {
                "Recovery could not complete. Try again, or open details for technical information."
                    .to_owned()
            }
            _ => super::guided::plain_restore_error(error).to_owned(),
        };
        for line in wrap_words(&text, usize::from(width)) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::AMBER),
            )));
        }
        body.push(Line::from(""));
    }
    let recovery: Vec<&crate::quarantine::OperationRecord> = app
        .quarantine()
        .operations()
        .iter()
        .filter(|operation| operation.state == crate::quarantine::OperationState::RecoveryRequired)
        .collect();
    if !recovery.is_empty() && (!compact || app.quarantine().last_purge().is_none()) {
        if compact {
            body.push(Line::from(Span::styled(
                truncate_chars(
                    &if recovery.len() == 1 {
                        "1 needs inspection; no auto action".to_owned()
                    } else {
                        format!(
                            "{} need inspection; no auto action",
                            super::guided::format_count(recovery.len())
                        )
                    },
                    usize::from(width),
                ),
                Style::default().fg(theme::AMBER),
            )));
            if let Some(operation) = recovery.first() {
                let reason = operation
                    .message
                    .as_deref()
                    .map_or_else(|| "requires inspection".to_owned(), plain_purge_failure);
                body.push(Line::from(Span::styled(
                    truncate_chars(
                        &format!("· {} — {}", operation.operation_id, reason),
                        usize::from(width),
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
        } else {
            body.push(Line::from(Span::styled(
                format!(
                    "{} item(s) need inspection after an interrupted operation:",
                    super::guided::format_count(recovery.len())
                ),
                Style::default().fg(theme::AMBER),
            )));
            for operation in recovery.iter().take(3) {
                let reason = operation
                    .message
                    .as_deref()
                    .map_or_else(|| "requires inspection".to_owned(), plain_purge_failure);
                body.push(Line::from(Span::styled(
                    format!(
                        "· {} ({}) — {} (kept for recovery)",
                        super::guided::friendly_location(&operation.original_path),
                        operation.operation_id,
                        truncate_chars(&reason, 72)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            body.push(Line::from(Span::styled(
                "Recovery only inspects; it never deletes, retries, or finalizes automatically.",
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(""));
        }
    }
    if let Some(outcome) = app.quarantine().last_purge() {
        let removed = outcome.removed.len();
        let failures = &outcome.failures;
        if compact {
            let partial_any = failures.iter().any(|failure| failure.partial);
            if removed == 0 && !failures.is_empty() {
                body.push(Line::from(Span::styled(
                    if partial_any {
                        "REMOVAL DID NOT COMPLETE"
                    } else {
                        "NOTHING WAS PERMANENTLY REMOVED"
                    },
                    Style::default()
                        .fg(theme::AMBER)
                        .add_modifier(Modifier::BOLD),
                )));
                body.push(Line::from(Span::styled(
                    format!(
                        "{} item(s) {}; held/recovery kept.",
                        super::guided::format_count(failures.len()),
                        if partial_any {
                            "not fully removed"
                        } else {
                            "refused"
                        }
                    ),
                    Style::default().fg(theme::TEXT),
                )));
            } else {
                body.push(Line::from(Span::styled(
                    format!(
                        "Permanently removed {} item(s) · {} apparent",
                        super::guided::format_count(removed),
                        super::guided::format_size(outcome.removed_bytes)
                    ),
                    Style::default().fg(theme::GREEN),
                )));
            }
            for failure in failures.iter().take(2) {
                body.push(Line::from(Span::styled(
                    truncate_chars(
                        &format!(
                            "· {} — {}",
                            failure.operation_id,
                            plain_purge_failure(&failure.reason)
                        ),
                        usize::from(width),
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if failures.len() > 2 {
                body.push(Line::from(Span::styled(
                    format!("· and {} more", failures.len() - 2),
                    Style::default().fg(theme::MUTED),
                )));
            }
            let partial_deleted = outcome.partially_deleted_bytes();
            let unreconciled_deleted = outcome.unreconciled_deleted_bytes();
            if partial_deleted > 0 || unreconciled_deleted > 0 {
                let mut parts = Vec::new();
                if partial_deleted > 0 {
                    parts.push(format!(
                        "{} deleted before stopping",
                        super::guided::format_size(partial_deleted)
                    ));
                }
                if unreconciled_deleted > 0 {
                    parts.push(format!(
                        "{} deleted (not finalized)",
                        super::guided::format_size(unreconciled_deleted)
                    ));
                }
                body.push(Line::from(Span::styled(
                    truncate_chars(&parts.join(" · "), usize::from(width)),
                    Style::default().fg(theme::AMBER),
                )));
            }
            let storage = if removed == 0 && partial_deleted == 0 && unreconciled_deleted == 0 {
                "No disk space reclaimed: nothing removed.".to_owned()
            } else {
                match outcome.free_delta() {
                    Some(delta) if delta > 0 => format!(
                        "Reclaimed: {} (measured)",
                        super::guided::format_size(u64::try_from(delta).unwrap_or(0))
                    ),
                    Some(0) => "Reclaimed: 0 B (measured)".to_owned(),
                    Some(delta) => format!(
                        "Free space decreased by {}",
                        super::guided::format_size(delta.unsigned_abs())
                    ),
                    None => "Reclaim measurement unavailable".to_owned(),
                }
            };
            body.push(Line::from(Span::styled(
                truncate_chars(&storage, usize::from(width)),
                Style::default().fg(theme::MUTED),
            )));
            body.push(Line::from(""));
        } else {
            if removed == 0 && !failures.is_empty() {
                let partial = failures.iter().any(|failure| failure.partial);
                body.push(Line::from(Span::styled(
                    if partial {
                        "REMOVAL DID NOT COMPLETE"
                    } else {
                        "NOTHING WAS PERMANENTLY REMOVED"
                    },
                    Style::default()
                        .fg(theme::AMBER)
                        .add_modifier(Modifier::BOLD),
                )));
                body.push(Line::from(Span::styled(
                if partial {
                    format!(
                        "{} selected item(s) could not be fully removed; recovery records were kept.",
                        super::guided::format_count(failures.len())
                    )
                } else {
                    format!(
                        "{} selected item(s) were refused; their stored files were kept.",
                        super::guided::format_count(failures.len())
                    )
                },
                Style::default().fg(theme::TEXT),
            )));
            } else {
                body.push(Line::from(Span::styled(
                    format!(
                        "Permanently removed {} item(s) · {} apparent size deleted from holding",
                        super::guided::format_count(removed),
                        super::guided::format_size(outcome.removed_bytes)
                    ),
                    Style::default().fg(theme::GREEN),
                )));
                if !failures.is_empty() {
                    body.push(Line::from(Span::styled(
                        format!(
                            "{} selected item(s) could not be removed and stay in holding:",
                            super::guided::format_count(failures.len())
                        ),
                        Style::default().fg(theme::AMBER),
                    )));
                }
            }
            for failure in failures.iter().take(5) {
                let label = app
                    .quarantine()
                    .operations()
                    .iter()
                    .find(|operation| operation.operation_id == failure.operation_id)
                    .map_or_else(
                        || failure.operation_id.clone(),
                        |operation| {
                            format!(
                                "{} ({})",
                                super::guided::friendly_location(&operation.original_path),
                                failure.operation_id
                            )
                        },
                    );
                let explanation = plain_purge_failure(&failure.reason);
                let text = if failure.partial && failure.payload_remains {
                    format!(
                        "· {label} — partially deleted: {explanation}; recovery record kept, remaining files still stored"
                    )
                } else if failure.partial {
                    format!("· {label} — could not be finalized: {explanation}")
                } else if failure.payload_remains {
                    format!("· {label} — {explanation}; stored files left in holding")
                } else {
                    format!("· {label} — {explanation}")
                };
                body.push(Line::from(Span::styled(
                    text,
                    Style::default().fg(theme::MUTED),
                )));
                if failure.deleted_bytes > 0 || failure.remaining_bytes.is_some_and(|left| left > 0)
                {
                    let mut parts = Vec::new();
                    if failure.deleted_bytes > 0 {
                        parts.push(format!(
                            "{} apparent deleted{}",
                            super::guided::format_size(failure.deleted_bytes),
                            if failure.partial && !failure.payload_remains {
                                " (not yet finalized)"
                            } else {
                                " before stopping"
                            }
                        ));
                    }
                    if let Some(left) = failure.remaining_bytes.filter(|left| *left > 0) {
                        parts.push(format!(
                            "{} apparent still stored",
                            super::guided::format_size(left)
                        ));
                    }
                    body.push(Line::from(Span::styled(
                        format!("    {}", parts.join(" · ")),
                        Style::default().fg(theme::MUTED),
                    )));
                }
            }
            if failures.len() > 5 {
                body.push(Line::from(Span::styled(
                    format!(
                        "· and {} more refused item(s)",
                        super::guided::format_count(failures.len() - 5)
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if !outcome.reconciled.is_empty() {
                body.push(Line::from(Span::styled(
                    format!(
                        "{} removed item(s) had changed while held (an application kept writing); \
                     the exact verified stored object was removed.",
                        super::guided::format_count(outcome.reconciled.len())
                    ),
                    Style::default().fg(theme::MUTED),
                )));
            }
            if !outcome.active_writers.is_empty() {
                body.push(Line::from(Span::styled(
                format!(
                    "An application still had files open here (process {}); the verified stored \
                     object was removed.",
                    outcome
                        .active_writers
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Style::default().fg(theme::AMBER),
            )));
            }
            if outcome.writer_detection_incomplete {
                body.push(Line::from(Span::styled(
                    "Some running processes could not be inspected; open-file state is uncertain.",
                    Style::default().fg(theme::MUTED),
                )));
            }
            let partial_deleted = outcome.partially_deleted_bytes();
            let unreconciled_deleted = outcome.unreconciled_deleted_bytes();
            if removed == 0 && partial_deleted == 0 && unreconciled_deleted == 0 {
                body.push(Line::from(Span::styled(
                    "No disk space was reclaimed because nothing was removed.",
                    Style::default().fg(theme::MUTED),
                )));
            } else {
                if removed == 0 {
                    let mut detail = String::from("No item was fully removed");
                    if partial_deleted > 0 {
                        detail.push_str("; ");
                        detail.push_str(&super::guided::format_size(partial_deleted));
                        detail.push_str(" apparent was deleted before stopping");
                    }
                    if unreconciled_deleted > 0 {
                        detail.push_str("; ");
                        detail.push_str(&super::guided::format_size(unreconciled_deleted));
                        detail.push_str(
                            " apparent was deleted but is not finalized in the holding list",
                        );
                    }
                    body.push(Line::from(Span::styled(
                        detail,
                        Style::default().fg(theme::AMBER),
                    )));
                } else {
                    if partial_deleted > 0 {
                        body.push(Line::from(Span::styled(
                            format!(
                                "Additional {} apparent deleted before a failure stopped",
                                super::guided::format_size(partial_deleted)
                            ),
                            Style::default().fg(theme::AMBER),
                        )));
                    }
                    if unreconciled_deleted > 0 {
                        body.push(Line::from(Span::styled(
                        format!(
                            "Additional {} apparent deleted but not finalized in the holding list",
                            super::guided::format_size(unreconciled_deleted)
                        ),
                        Style::default().fg(theme::AMBER),
                    )));
                    }
                }
                match outcome.free_delta() {
                    Some(delta) if delta > 0 => body.push(Line::from(Span::styled(
                        format!(
                            "Storage reclaimed: {} (measured free-space change)",
                            super::guided::format_size(u64::try_from(delta).unwrap_or(0))
                        ),
                        Style::default().fg(theme::GREEN),
                    ))),
                    Some(0) => body.push(Line::from(Span::styled(
                        "Storage reclaimed: 0 B (measured free-space change)",
                        Style::default().fg(theme::MUTED),
                    ))),
                    Some(delta) => body.push(Line::from(Span::styled(
                        format!(
                            "Free space decreased by {} (measured)",
                            super::guided::format_size(delta.unsigned_abs())
                        ),
                        Style::default().fg(theme::AMBER),
                    ))),
                    None => body.push(Line::from(Span::styled(
                        "Storage reclaimed: measurement unavailable",
                        Style::default().fg(theme::MUTED),
                    ))),
                }
            }
            body.push(Line::from(""));
        }
    }

    if held.is_empty() {
        body.push(Line::from(Span::styled(
            "Moved items wait here. You can restore them whenever you want.",
            Style::default().fg(theme::MUTED),
        )));
    } else if app.quarantine().is_confirming_purge() {
        let approval = app.quarantine().pending_purge_approval();
        let approval_count = approval.map_or(selected_items.len(), |a| a.operation_ids.len());
        let total_apparent = approval.map_or(selected_bytes, |a| a.total_apparent_bytes);
        body.push(Line::from(Span::styled(
            format!(
                "Permanently remove {} selected item(s)?",
                super::guided::format_count(approval_count)
            ),
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        )));
        body.push(Line::from(Span::styled(
            if approval_count == 1 {
                "Single-operation permanent removal — this exact operation only.".to_owned()
            } else {
                format!(
                    "Batch permanent removal — exact batch of {} operations; nothing else is authorized.",
                    super::guided::format_count(approval_count)
                )
            },
            Style::default().fg(theme::AMBER),
        )));
        body.push(Line::from(Span::styled(
            format!(
                "Logical apparent: {} · Allocated: {}",
                super::guided::format_size(total_apparent),
                approval
                    .and_then(|a| a.total_allocated_bytes)
                    .map_or_else(|| "not measured".to_owned(), super::guided::format_size)
            ),
            Style::default().fg(theme::TEXT),
        )));
        if let Some(reservation) = app.quarantine().pending_reservation() {
            body.push(Line::from(Span::styled(
                format!(
                    "Reserved: {} · {} · {} · session {}",
                    reservation.reservation_id,
                    reservation.reservation_type.as_str(),
                    reservation.state.as_str(),
                    reservation.session_id
                ),
                Style::default().fg(theme::MUTED),
            )));
        } else {
            body.push(Line::from(Span::styled(
                "Approval prepared — no durable reservation persisted in this context.",
                Style::default().fg(theme::MUTED),
            )));
        }
        body.push(Line::from(Span::styled(
            "Declining cancels this approval and releases any pending reservation.",
            Style::default().fg(theme::MUTED),
        )));
        if let Some(approval) = approval {
            for line in wrap_words(
                &format!("Approval snapshot: {}", approval.approval_fingerprint),
                usize::from(width),
            ) {
                body.push(Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        body.push(Line::from(Span::styled(
            "These exact payloads will be permanently deleted; actual freed space is measured after removal.",
            Style::default().fg(theme::TEXT),
        )));
        body.push(Line::from(""));
        for item in selected_items.iter().take(10) {
            body.push(Line::from(Span::styled(
                format!(
                    "· {} · {} · {}",
                    item.operation_id,
                    super::guided::friendly_location(&item.original_path),
                    super::guided::format_size(item.actual_bytes.unwrap_or(item.expected_bytes))
                ),
                Style::default().fg(theme::TEXT),
            )));
            for line in wrap_words(
                &format!("  original: {}", item.original_path.display()),
                usize::from(width),
            ) {
                body.push(Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::MUTED),
                )));
            }
            for line in wrap_words(
                &format!("  holding:  {}", item.payload_path.display()),
                usize::from(width),
            ) {
                body.push(Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::MUTED),
                )));
            }
        }
        if selected_items.len() > 10 {
            body.push(Line::from(Span::styled(
                format!(
                    "· and {} more item(s)",
                    super::guided::format_count(selected_items.len() - 10)
                ),
                Style::default().fg(theme::MUTED),
            )));
        }
        body.push(Line::from(""));
        for line in wrap_words(
            "This cannot be undone. These items will not be restorable after removal.",
            usize::from(width),
        ) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::AMBER),
            )));
        }
        body.push(Line::from(""));
        body.push(Line::from(Span::styled(
            "Use permanent removal only when you are sure.",
            Style::default().fg(theme::MUTED),
        )));
    } else if app.quarantine().is_confirming_restore() {
        let cursor = app
            .quarantine()
            .selected()
            .min(held.len().saturating_sub(1));
        let item = held[cursor];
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
        let cursor = app
            .quarantine()
            .selected()
            .min(held.len().saturating_sub(1));
        let visible = usize::from(chunks[1].height.saturating_sub(3)).max(1);
        let offset = cursor.saturating_sub(visible.saturating_sub(1));
        for (index, item) in held.iter().enumerate().skip(offset).take(visible) {
            let marker = if index == cursor { ">" } else { " " };
            let check = if selected.contains(&item.operation_id) {
                "[x]"
            } else {
                "[ ]"
            };
            let color = if index == cursor {
                theme::ACCENT
            } else {
                theme::TEXT
            };
            let name_width = usize::from(width).saturating_sub(18).clamp(12, 64);
            body.push(Line::from(Span::styled(
                format!(
                    "{marker} {check} {:<name_width$} {:>10}",
                    truncate_chars(
                        super::guided::friendly_location(&item.original_path),
                        name_width
                    ),
                    super::guided::format_size(crate::core::scan::primary_bytes(
                        item.actual_bytes.unwrap_or(item.expected_bytes),
                        item.actual_allocated_bytes,
                    ))
                ),
                Style::default().fg(color),
            )));
        }
        body.push(Line::from(""));
        for line in wrap_words(
            "Restore keeps the item. Permanently remove deletes it to free storage.",
            usize::from(width),
        ) {
            body.push(Line::from(Span::styled(
                line,
                Style::default().fg(theme::MUTED),
            )));
        }
    }
    render_body(frame, body, chunks[1]);

    if app.quarantine().is_confirming_purge() {
        action_footer(
            frame,
            chunks[2],
            if width < 60 {
                "[Y] Remove permanently   [N] Cancel"
            } else {
                "[ Y ] Permanently remove selected     [ N ] Cancel"
            },
            "? help",
        );
    } else if app.quarantine().is_confirming_restore() {
        action_footer(
            frame,
            chunks[2],
            if width < 60 {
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
            if width < 60 {
                "[ R ] Restore   [ P ] Remove selected"
            } else {
                "[ R ] Restore highlighted   [ P ] Permanently remove selected"
            },
            "space select   ·   A all   ·   N none   ·   esc back   ·   d details",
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
            shortcuts.push(Shortcut {
                key: "i",
                action: "check with AI",
                detail: "After the scan, ask the AI model to investigate. It only looks; cleanup still needs your approval.",
            });
            shortcuts.push(Shortcut {
                key: "m",
                action: "AI settings",
                detail: "Connect OpenRouter, choose a model, or remove the stored key.",
            });
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            {
                if app.opencode_status().recheckable() {
                    shortcuts.push(Shortcut {
                        key: "t",
                        action: "check again",
                        detail: "Re-check whether the OpenCode database is safe. Read-only.",
                    });
                }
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
            shortcuts.push(Shortcut {
                key: "enter",
                action: "review",
                detail: "Open the safe cleanup review. Nothing is moved yet.",
            });
            shortcuts.push(Shortcut {
                key: "r",
                action: "rescan",
                detail: "Run the read-only check again.",
            });
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            {
                if app.opencode_status().recheckable() {
                    shortcuts.push(Shortcut {
                        key: "t",
                        action: "check again",
                        detail: "Re-check whether the OpenCode database is safe. Read-only.",
                    });
                }
            }
            shortcuts.push(Shortcut {
                key: "d",
                action: "details",
                detail: "Open the technical candidate list.",
            });
        }
        View::OpenCode => {
            shortcuts.push(Shortcut {
                key: "enter",
                action: "check or continue",
                detail: "Re-check OpenCode access, open a project, or return from a result.",
            });
            shortcuts.push(Shortcut {
                key: "space",
                action: "select",
                detail: "Toggle a project's eligible conversations or one conversation.",
            });
            shortcuts.push(Shortcut {
                key: "r",
                action: "review",
                detail: "Review the exact selected conversations and potential recovery.",
            });
            shortcuts.push(Shortcut {
                key: "esc",
                action: "back",
                detail: "Return to the project list, or leave OpenCode cleanup.",
            });
        }
        View::Why => {
            shortcuts.push(Shortcut {
                key: "j/k",
                action: "switch category",
                detail: "Look at the plain-language explanation for another category.",
            });
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            {
                if app.opencode_status().available {
                    shortcuts.push(Shortcut {
                        key: "t",
                        action: "check again",
                        detail: "Re-check whether the OpenCode database is safe. Read-only.",
                    });
                }
            }
            shortcuts.push(Shortcut {
                key: "esc",
                action: "back",
                detail: "Return to the previous screen.",
            });
        }
        View::Review => {
            if app.plan().is_confirming() {
                shortcuts.push(Shortcut {
                    key: "y/n",
                    action: "confirm/cancel",
                    detail: "Approve or decline the exact cleanup scope shown on screen.",
                });
            } else {
                shortcuts.push(Shortcut {
                    key: "space",
                    action: "select",
                    detail: "Toggle the highlighted safe category.",
                });
                shortcuts.push(Shortcut {
                    key: "a/n",
                    action: "all/none",
                    detail: "Select every safe category or clear the selection.",
                });
                shortcuts.push(Shortcut {
                    key: "enter",
                    action: "clean",
                    detail: "Prepare the selected safe items and show the confirmation.",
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
        View::AiSettings => {
            shortcuts.push(Shortcut {
                key: "enter",
                action: "use model",
                detail: "Save the highlighted model as your AI model.",
            });
            shortcuts.push(Shortcut {
                key: "t",
                action: "test connection",
                detail: "Check the stored key and model without running an investigation.",
            });
            shortcuts.push(Shortcut {
                key: "r",
                action: "replace key",
                detail: "Test a new key first; the saved key only changes after a successful test.",
            });
            shortcuts.push(Shortcut {
                key: "x",
                action: "disconnect",
                detail: "Remove the stored key. Your model choice and history are kept.",
            });
        }
        View::Agent => {
            shortcuts.push(Shortcut {
                key: "c",
                action: "cancel",
                detail: "Stop the AI investigation. The deterministic scan is unaffected.",
            });
            shortcuts.push(Shortcut {
                key: "d",
                action: "details",
                detail: "Show raw checks, evidence and the AI's final text.",
            });
            shortcuts.push(Shortcut {
                key: "r",
                action: "open review",
                detail: "Open the deterministic cleanup review. Nothing is cleaned by the AI.",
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
    if !matches!(app.view(), View::Summary | View::Review | View::Outcome) {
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
        View::Discovery
        | View::Summary
        | View::Review
        | View::Why
        | View::OpenCode
        | View::AiSettings
        | View::Agent => 1,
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
            ("enter", "review safe cleanup"),
            ("r", "rescan"),
            ("d", "details"),
            ("esc", "back"),
            ("q", "quit"),
        ],
        View::OpenCode => vec![
            ("enter", "check again / open project / finish"),
            ("space", "select project or conversation"),
            ("a/n", "select all / none"),
            ("r", "review selected"),
            ("v", "optimize database (review only)"),
            ("esc", "back"),
            ("q", "quit"),
        ],
        View::Why => vec![
            ("j/k", "switch category"),
            ("esc", "back"),
            ("? help", "help"),
            ("q", "quit"),
        ],
        View::Review => vec![
            ("space", "select or deselect the highlighted safe category"),
            ("a", "select all safe categories"),
            ("n", "select none"),
            ("enter", "clean selected"),
            ("esc", "back"),
            ("d", "details"),
            ("q", "quit"),
        ],
        View::Outcome => vec![
            ("enter", "done"),
            ("r", "put items back"),
            ("d", "details"),
            ("q", "quit"),
        ],
        View::AiSettings => vec![
            ("enter", "use this model"),
            ("t", "test connection"),
            ("r", "replace key"),
            ("x", "disconnect"),
            ("esc", "back"),
            ("q", "quit"),
        ],
        View::Agent => vec![
            ("c", "cancel the AI check"),
            ("d", "show details"),
            ("r", "open cleanup review"),
            ("enter", "back to overview"),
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
            ("enter", "check my disk"),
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
        "  Safe to move: items CleanForge can move to the holding area.",
        "  Left alone: not sure, or app data. CleanForge does not touch it.",
        "  Everything else: the rest of the used disk.",
        "  Free: unused space.",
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
        View::Summary
        | View::Review
        | View::Why
        | View::OpenCode
        | View::Outcome
        | View::AiSettings
        | View::Agent => {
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
    // The technical quarantine view lists every manifest record (including
    // ones needing attention); the highlight follows the held-item cursor
    // so it always points at the operation the actions would target.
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
    let selected = app
        .quarantine()
        .selected_operation()
        .and_then(|current| {
            operations
                .iter()
                .position(|operation| operation.operation_id == current.operation_id)
        })
        .unwrap_or(0)
        .min(operations.len() - 1);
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
                handle: None,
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
                handle: None,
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

    /// Manifest with closed records interleaved before two held items,
    /// matching a real holding area after earlier skipped runs.
    #[derive(Debug, Default)]
    struct MixedHoldingCleanup {
        restored: std::sync::Mutex<Vec<String>>,
        purged: std::sync::Mutex<Vec<String>>,
    }

    impl CleanupService for MixedHoldingCleanup {
        fn build(
            &self,
            discovery: &DiscoveryReport,
            selected: Option<&[String]>,
            approved_review_ids: &[String],
        ) -> Result<PlanOutcome, String> {
            ImmediateCleanup.build(discovery, selected, approved_review_ids)
        }
        fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
            ImmediateCleanup.execute(plan)
        }
        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            let record = |id: &str, bytes: u64, state: OperationState| OperationRecord {
                operation_id: id.to_owned(),
                candidate_id: format!("cf-{id}"),
                plan_id: Some("plan-ui".to_owned()),
                plan_root: None,
                original_path: std::path::PathBuf::from(format!("/home/dev/{id}")),
                payload_path: std::path::PathBuf::from(format!(
                    "/data/quarantine/payloads/{id}/item"
                )),
                device: 1,
                inode: 2,
                source_kind: SourceKind::Directory,
                expected_bytes: bytes,
                actual_bytes: Some(bytes),
                actual_allocated_bytes: None,
                actual_files: Some(1),
                actual_directories: Some(1),
                created_at_unix_ms: 1,
                updated_at_unix_ms: 1,
                recovery_from: None,
                purge_started: false,
                mount_id: None,
                birth_time_secs: None,
                birth_time_nanos: None,
                state,
                message: None,
            };
            Ok(vec![
                record("op-failed", 10, OperationState::Failed),
                record("op-a", 100, OperationState::Quarantined),
                record("op-b", 200, OperationState::Quarantined),
            ])
        }
        fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
            self.restored
                .lock()
                .expect("lock")
                .push(operation_id.to_owned());
            Ok(RestoreOutcome {
                operation_id: operation_id.to_owned(),
                restored_path: std::path::PathBuf::from("/home/dev/x"),
                apparent_bytes: Some(1),
                allocated_bytes: None,
            })
        }
        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
                purged: Vec::new(),
            })
        }
        fn purge(
            &self,
            operation_ids: &[String],
            approved: &[String],
        ) -> Result<crate::quarantine::PurgeOutcome, String> {
            if operation_ids != approved {
                return Err("approval mismatch".to_owned());
            }
            self.purged
                .lock()
                .expect("lock")
                .extend(operation_ids.iter().cloned());
            Ok(crate::quarantine::PurgeOutcome {
                removed: operation_ids.to_vec(),
                removed_bytes: 300,
                free_before: Some(1),
                free_after: Some(301),
                failures: Vec::new(),
                reconciled: Vec::new(),
                active_writers: Vec::new(),
                writer_detection_incomplete: false,
            })
        }
    }

    fn mixed_holding_app() -> App {
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(MixedHoldingCleanup::default());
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
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        app
    }

    /// Cleanup service whose executor rejects every item (zero bytes moved).
    #[derive(Debug)]
    struct ZeroMoveCleanup;

    impl CleanupService for ZeroMoveCleanup {
        fn build(
            &self,
            discovery: &DiscoveryReport,
            selected: Option<&[String]>,
            approved_review_ids: &[String],
        ) -> Result<PlanOutcome, String> {
            ImmediateCleanup.build(discovery, selected, approved_review_ids)
        }
        fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
            let (sender, outcome) = mpsc::channel();
            let operations: Vec<crate::executor::OperationOutcome> = plan
                .candidates
                .iter()
                .map(|candidate| crate::executor::OperationOutcome {
                    candidate_id: candidate.candidate_id.clone(),
                    path: std::path::PathBuf::from(&candidate.path),
                    status: crate::executor::OperationStatus::Skipped {
                        reason: "directory contents changed since planning".to_owned(),
                    },
                    detail: crate::executor::OperationDetail {
                        planned_bytes: candidate.apparent_size,
                        plan_fingerprint: Some("plan-fp-0001".to_owned()),
                        executor_fingerprint: Some("exec-fp-0002".to_owned()),
                        reason_code: Some("fingerprint_changed".to_owned()),
                        renamed: false,
                    },
                })
                .collect();
            let report = crate::executor::ExecutionReport {
                plan_id: plan.plan_id.clone(),
                operations,
                quarantined_apparent_bytes: 0,
                quarantined_allocated_bytes: Some(0),
                failed: 0,
                started_unix_ms: 0,
                finished_unix_ms: 1,
                duration_ms: 1,
            };
            let _sent = sender.send(Ok(super::super::cleanup::ExecutionOutcome {
                report,
                free_before: Some(1_000_000),
                free_after: Some(1_000_000),
            }));
            Ok(CleanupSession {
                outcome,
                cancellation: crate::core::scan::CancellationToken::new(),
                handle: None,
            })
        }
        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(Vec::new())
        }
        fn restore(&self, _operation_id: &str) -> Result<RestoreOutcome, String> {
            Err("nothing held".to_owned())
        }
        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
                purged: Vec::new(),
            })
        }
    }

    fn zero_move_app() -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = Arc::new(ZeroMoveCleanup);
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
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..100 {
            app.poll();
            if app.plan().is_confirming() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.view() == crate::tui::app::View::Outcome {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        app
    }

    /// Stateful holding service: purge deletes selected records from its
    /// manifest (optionally failing some ids), restore records the call.
    #[derive(Debug)]
    struct StatefulHolding {
        ops: std::sync::Mutex<Vec<OperationRecord>>,
        fail_ids: std::sync::Mutex<Vec<String>>,
        reconcile_ids: std::sync::Mutex<Vec<String>>,
        writers: std::sync::Mutex<Vec<u32>>,
        writer_detection_incomplete: bool,
        restore_calls: std::sync::Mutex<Vec<String>>,
        purge_calls: std::sync::Mutex<Vec<Vec<String>>>,
        forced_outcome: std::sync::Mutex<Option<crate::quarantine::PurgeOutcome>>,
    }

    impl StatefulHolding {
        fn new(held: &[(&str, u64)], failed: &[(&str, u64)]) -> Self {
            let record = |id: &str, bytes: u64, state: OperationState| OperationRecord {
                operation_id: id.to_owned(),
                candidate_id: format!("cf-{id}"),
                plan_id: Some("plan-ui".to_owned()),
                plan_root: None,
                original_path: std::path::PathBuf::from(format!("/home/dev/{id}")),
                payload_path: std::path::PathBuf::from(format!(
                    "/data/quarantine/payloads/{id}/item"
                )),
                device: 1,
                inode: 2,
                source_kind: SourceKind::Directory,
                expected_bytes: bytes,
                actual_bytes: Some(bytes),
                actual_allocated_bytes: None,
                actual_files: Some(1),
                actual_directories: Some(1),
                created_at_unix_ms: 1,
                updated_at_unix_ms: 1,
                recovery_from: None,
                purge_started: false,
                mount_id: None,
                birth_time_secs: None,
                birth_time_nanos: None,
                state,
                message: None,
            };
            let mut ops = Vec::new();
            for (id, bytes) in failed {
                ops.push(record(id, *bytes, OperationState::Failed));
            }
            for (id, bytes) in held {
                ops.push(record(id, *bytes, OperationState::Quarantined));
            }
            Self {
                ops: std::sync::Mutex::new(ops),
                fail_ids: std::sync::Mutex::new(Vec::new()),
                reconcile_ids: std::sync::Mutex::new(Vec::new()),
                writers: std::sync::Mutex::new(Vec::new()),
                writer_detection_incomplete: false,
                restore_calls: std::sync::Mutex::new(Vec::new()),
                purge_calls: std::sync::Mutex::new(Vec::new()),
                forced_outcome: std::sync::Mutex::new(None),
            }
        }
    }

    impl CleanupService for StatefulHolding {
        fn build(
            &self,
            discovery: &DiscoveryReport,
            selected: Option<&[String]>,
            approved_review_ids: &[String],
        ) -> Result<PlanOutcome, String> {
            ImmediateCleanup.build(discovery, selected, approved_review_ids)
        }
        fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
            ImmediateCleanup.execute(plan)
        }
        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(self.ops.lock().expect("lock").clone())
        }
        fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
            self.restore_calls
                .lock()
                .expect("lock")
                .push(operation_id.to_owned());
            Err("restore should not be called by purge".to_owned())
        }
        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
                purged: Vec::new(),
            })
        }
        fn purge(
            &self,
            operation_ids: &[String],
            approved: &[String],
        ) -> Result<crate::quarantine::PurgeOutcome, String> {
            if operation_ids != approved {
                return Err("approval mismatch".to_owned());
            }
            self.purge_calls
                .lock()
                .expect("lock")
                .push(operation_ids.to_vec());
            if let Some(outcome) = self.forced_outcome.lock().expect("lock").clone() {
                return Ok(outcome);
            }
            let fail = self.fail_ids.lock().expect("lock").clone();
            let reconcile = self.reconcile_ids.lock().expect("lock").clone();
            let mut ops = self.ops.lock().expect("lock");
            let mut removed = Vec::new();
            let mut removed_bytes = 0_u64;
            let mut failures = Vec::new();
            let mut reconciled = Vec::new();
            for id in operation_ids {
                if fail.contains(id) {
                    failures.push(crate::quarantine::PurgeFailure {
                        operation_id: id.clone(),
                        reason: "stored object identity no longer matches the record".to_owned(),
                        partial: false,
                        payload_remains: true,
                        remaining_bytes: None,
                        deleted_bytes: 0,
                    });
                    continue;
                }
                if let Some(index) = ops.iter().position(|op| &op.operation_id == id) {
                    let record = ops.remove(index);
                    removed_bytes += record.actual_bytes.unwrap_or(0);
                    if reconcile.contains(id) {
                        reconciled.push(crate::quarantine::PurgeReconciliation {
                            operation_id: id.clone(),
                            recorded_bytes: record.actual_bytes.unwrap_or(0),
                            measured_bytes: record.actual_bytes.unwrap_or(0) + 2772,
                        });
                    }
                    removed.push(id.clone());
                } else {
                    failures.push(crate::quarantine::PurgeFailure {
                        operation_id: id.clone(),
                        reason: "no longer in the holding manifest".to_owned(),
                        partial: false,
                        payload_remains: false,
                        remaining_bytes: None,
                        deleted_bytes: 0,
                    });
                }
            }
            Ok(crate::quarantine::PurgeOutcome {
                removed,
                removed_bytes,
                free_before: Some(1_000),
                free_after: Some(1_000 + removed_bytes),
                failures,
                reconciled,
                active_writers: self.writers.lock().expect("lock").clone(),
                writer_detection_incomplete: self.writer_detection_incomplete,
            })
        }
    }

    fn stateful_holding_app(service: Arc<StatefulHolding>, fail: &[&str]) -> App {
        *service.fail_ids.lock().expect("lock") = fail.iter().map(|id| (*id).to_owned()).collect();
        let discovery_state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: discovery_report(),
            })),
            Ok(DiscoveryRequest::default()),
        );
        let cleanup: Arc<dyn CleanupService> = service;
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
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        app
    }

    /// Cleanup service with a canned plan and one quarantined operation.
    #[derive(Debug)]
    struct ImmediateCleanup;

    impl CleanupService for ImmediateCleanup {
        fn build(
            &self,
            discovery: &DiscoveryReport,
            selected: Option<&[String]>,
            approved_review_ids: &[String],
        ) -> Result<PlanOutcome, String> {
            let wanted: std::collections::HashSet<&str> = selected
                .map(|ids| ids.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let approved: std::collections::HashSet<&str> =
                approved_review_ids.iter().map(String::as_str).collect();
            let candidates: Vec<PlanCandidate> = discovery
                .candidates
                .iter()
                .filter(|candidate| {
                    (candidate.eligibility == CleanupEligibility::PlanningEligible
                        || (candidate.eligibility == CleanupEligibility::ReviewRequired
                            && approved.contains(candidate.id.as_str())))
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
                        candidate.eligibility == CleanupEligibility::Protected
                            || (candidate.eligibility == CleanupEligibility::ReviewRequired
                                && !approved.contains(candidate.id.as_str()))
                    })
                    .count(),
                excluded_summary: Vec::new(),
                excluded_items: Vec::new(),
                excluded_bytes: 0,
                unknown: 0,
                destination: "/data/holding/payloads".to_owned(),
            })
        }

        fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
            let (sender, outcome) = mpsc::channel();
            let mut operations: Vec<crate::executor::OperationOutcome> = plan
                .candidates
                .iter()
                .enumerate()
                .map(|(index, candidate)| crate::executor::OperationOutcome {
                    candidate_id: candidate.candidate_id.clone(),
                    path: std::path::PathBuf::from(&candidate.path),
                    status: crate::executor::OperationStatus::Quarantined {
                        // First item shares the canned list() id so the
                        // outcome -> holding preselection is testable.
                        operation_id: if index == 0 {
                            "op-ui".to_owned()
                        } else {
                            format!("op-{}", candidate.candidate_id)
                        },
                        apparent_bytes: Some(candidate.apparent_size),
                        allocated_bytes: candidate.allocated_size,
                        expected_bytes: candidate.apparent_size,
                    },
                    detail: crate::executor::OperationDetail {
                        planned_bytes: candidate.apparent_size,
                        renamed: true,
                        ..crate::executor::OperationDetail::default()
                    },
                })
                .collect();
            operations.push(crate::executor::OperationOutcome {
                candidate_id: "cf-attention".to_owned(),
                path: std::path::PathBuf::from("/home/dev/needs-a-look"),
                status: crate::executor::OperationStatus::Skipped {
                    reason: "directory contents changed since planning".to_owned(),
                },
                detail: crate::executor::OperationDetail {
                    planned_bytes: 1024,
                    plan_fingerprint: Some("plan-fp".to_owned()),
                    executor_fingerprint: Some("exec-fp".to_owned()),
                    reason_code: Some("fingerprint_changed".to_owned()),
                    renamed: false,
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
                handle: None,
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
                purge_started: false,
                mount_id: None,
                birth_time_secs: None,
                birth_time_nanos: None,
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

        fn purge(
            &self,
            operation_ids: &[String],
            approved: &[String],
        ) -> Result<crate::quarantine::PurgeOutcome, String> {
            if operation_ids != approved {
                return Err("approval mismatch".to_owned());
            }
            let removed_bytes = 2048 * u64::try_from(operation_ids.len()).unwrap_or(0);
            Ok(crate::quarantine::PurgeOutcome {
                removed: operation_ids.to_vec(),
                removed_bytes,
                free_before: Some(1_000_000),
                free_after: Some(1_000_000 + removed_bytes),
                failures: Vec::new(),
                reconciled: Vec::new(),
                active_writers: Vec::new(),
                writer_detection_incomplete: false,
            })
        }

        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
                purged: Vec::new(),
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

    /// Cleanup service whose planner excludes everything (empty plan).
    #[derive(Debug)]
    struct EmptyPlanCleanup;

    impl CleanupService for EmptyPlanCleanup {
        fn build(
            &self,
            _discovery: &DiscoveryReport,
            _selected: Option<&[String]>,
            _approved_review_ids: &[String],
        ) -> Result<PlanOutcome, String> {
            Ok(PlanOutcome {
                plan: None,
                excluded: 2,
                excluded_summary: vec![
                    "changed since the scan: 1 item(s)".to_owned(),
                    "on another filesystem than the safety storage: 1 item(s)".to_owned(),
                ],
                excluded_items: vec![
                    (
                        "/home/dev/.cache".to_owned(),
                        "changed since the scan".to_owned(),
                        6_400_000_000,
                    ),
                    (
                        "/home/dev/.npm".to_owned(),
                        "on another filesystem than the safety storage".to_owned(),
                        100_000_000,
                    ),
                ],
                excluded_bytes: 6_500_000_000,
                unknown: 0,
                destination: "/data/holding/payloads".to_owned(),
            })
        }
        fn execute(&self, _plan: &PlanRecord) -> Result<CleanupSession, String> {
            Err("no plan".to_owned())
        }
        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(Vec::new())
        }
        fn restore(&self, _operation_id: &str) -> Result<RestoreOutcome, String> {
            Err("nothing held".to_owned())
        }
        fn recover(&self) -> Result<RecoveryReport, String> {
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
                purged: Vec::new(),
            })
        }
    }

    fn grouped_app_with(cleanup: Arc<dyn CleanupService>) -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery {
                report: grouped_report(),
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
        .with_discovery(state)
        .with_cleanup(
            PlanState::new(Arc::clone(&cleanup)),
            QuarantineState::new(cleanup),
        );
        app.discovery_mut().start();
        app.poll();
        app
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
        table_app()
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
            _approved_review_ids: &[String],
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
                purge_started: false,
                mount_id: None,
                birth_time_secs: None,
                birth_time_nanos: None,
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
                purged: Vec::new(),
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
        assert!(text.contains("Free up space. Stay in control."), "{text}");
        assert!(text.contains("Cleanup opportunities"), "{text}");
        assert!(text.contains("Not scanned"), "{text}");
        assert!(
            text.contains("Scan my computer"),
            "missing primary action: {text}"
        );
        assert!(text.contains("Your disk:"), "missing disk usage: {text}");
        assert!(text.contains("Available:"), "{text}");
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
        assert!(text.contains("Scan my computer"), "{text}");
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
    fn overview_shows_cleanup_opportunities_and_results_follow() {
        let mut app = home_with_discovery();
        assert_eq!(app.view(), crate::tui::app::View::Overview);
        let text = draw(&app, 100, 30);
        assert!(text.contains("Cleanup opportunities"), "{text}");
        assert!(text.contains("npm / Node.js"), "{text}");
        assert!(text.contains("Safe to clean · 4.0 KiB"), "{text}");
        assert!(text.contains("Review & clean"), "{text}");
        assert!(!text.contains("/home/dev"), "paths must stay out: {text}");

        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        let results = draw(&app, 100, 30);
        assert!(results.contains("CLEANUP SUMMARY"), "{results}");
        assert!(results.contains("Potential space recovery"), "{results}");
        assert!(results.contains("READY TO REVIEW"), "{results}");
        assert!(results.contains("npm / Node.js"), "{results}");
        assert!(results.contains("Review safe items"), "{results}");
    }

    #[test]
    fn results_exclude_attention_bytes_from_the_safe_total() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 100, 30);
        assert!(
            text.contains("Potential space recovery (estimate)"),
            "{text}"
        );
        assert!(text.contains("4.0 KiB"), "{text}");
        assert!(text.contains("READY TO REVIEW"), "{text}");
        assert!(text.contains("CANNOT CLEAN YET"), "{text}");
        assert!(!text.contains("needs your decision"), "{text}");
        assert!(!text.contains("kept safe"), "{text}");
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
        let text = draw(&app, 100, 30);
        assert!(text.contains("needs safety check"), "{text}");
        assert!(text.contains("Review & clean"), "{text}");
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let results = draw(&app, 100, 30);
        assert!(results.contains("No safe cleanup found."), "{results}");
        assert!(results.contains("CANNOT CLEAN YET"), "{results}");
        // Needs-review items are now reachable from here (Enter -> x),
        // so the primary action is review, not a bare rescan.
        assert!(results.contains("Review needs-review items"), "{results}");
    }

    #[test]
    fn guided_confirmation_appears_after_async_build() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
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

    /// The reported workstation shape: 2 Temporary + 8 npm/Node
    /// candidates, all needs-review, approved with x.
    fn large_review_report() -> DiscoveryReport {
        let mut candidates = Vec::new();
        for index in 0..2_u64 {
            candidates.push(grouped_candidate(
                &format!("/home/dev/tmp/giant{index}"),
                CandidateCategory::Cache,
                CandidateSource::UserCache,
                3_800_000_000,
                CleanupEligibility::ReviewRequired,
            ));
        }
        for index in 0..8_u64 {
            candidates.push(grouped_candidate(
                &format!("/home/dev/project{index}/node_modules"),
                CandidateCategory::NodeModules,
                CandidateSource::NodeArtifacts,
                325_000_000,
                CleanupEligibility::ReviewRequired,
            ));
        }
        candidates.push(grouped_candidate(
            "/home/dev/keep",
            CandidateCategory::ClaudeCodeData,
            CandidateSource::ClaudeCode,
            1_000,
            CleanupEligibility::Protected,
        ));
        DiscoveryReport {
            root: std::path::PathBuf::from("/home/dev"),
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

    fn app_with_report(report: DiscoveryReport) -> App {
        let state = DiscoveryState::new(
            Box::new(Arc::new(ImmediateDiscovery { report })),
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

    #[test]
    fn approved_review_rows_with_large_estimates_reach_ready_to_clean() {
        let mut app = app_with_report(large_review_report());
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        let review = draw(&app, 100, 30);
        assert!(review.contains("No safe items right now."), "{review}");

        // Approve the Temporary row and the npm/Node row with x.
        for row in ["Temporary files", "npm / Node.js"] {
            let summary = app.cleanup_summary().expect("summary");
            let rows = crate::tui::cleanup_summary::category_rows(&summary);
            let index = rows
                .iter()
                .position(|candidate| candidate.name == row)
                .expect("row");
            app.on_key(key(crossterm::event::KeyCode::Char('j')));
            app.approve_review_row(index);
        }
        assert_eq!(app.approved_review_ids().len(), 10);
        let (bytes, items) = app.selected_totals();
        assert_eq!(items, 10);
        assert!(bytes > 10_000_000_000, "10.2 GiB selected: {bytes}");

        // Review & Continue must reach the confirmation, not loop back.
        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..200 {
            app.poll();
            if app.plan().is_confirming() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(app.plan().is_confirming(), "READY TO CLEAN must appear");
        let confirm = draw(&app, 100, 30);
        assert!(confirm.contains("READY TO CLEAN"), "{confirm}");
        assert!(confirm.contains("Size to clean"), "{confirm}");
        // Nothing is cleaned before the explicit y.
        assert!(app.plan().outcome().is_none());
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(!app.plan().is_confirming());
        assert!(app.plan().outcome().is_none());
    }

    #[test]
    fn why_screen_offers_real_actions_for_review_and_safe_rows() {
        let mut app = table_summary_app();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert_eq!(app.view(), crate::tui::app::View::Why);
        // Cursor starts on OpenCode; move to Claude Code (review-only).
        app.on_key(key(crossterm::event::KeyCode::Char('j')));
        let why = draw(&app, 100, 30);
        assert!(why.contains("Claude Code"), "{why}");
        assert!(why.contains("Needs review"), "{why}");
        assert!(why.contains('x'), "{why}");
        // `x` approves, then Enter reaches cleanup review.
        app.on_key(key(crossterm::event::KeyCode::Char('x')));
        assert!(
            !app.approved_review_ids().is_empty(),
            "x on Why approves the row for review"
        );
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        let review = draw(&app, 100, 30);
        assert!(review.contains("included (x)"), "{review}");
    }

    #[test]
    fn confirmation_shows_the_actual_approved_scope() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.set_view(crate::tui::app::View::Review);
        let text = draw(&app, 100, 30);
        assert!(text.contains("READY TO CLEAN"), "{text}");
        assert!(text.contains("Size to clean: 4.0 KiB"), "{text}");
        assert!(text.contains("Includes: Node.js builds"), "{text}");
        assert!(text.contains("Items to clean:"), "{text}");
        assert!(text.contains("[ Y ] Yes, clean selected"), "{text}");
        assert!(text.contains("can be restored"), "{text}");
    }

    #[test]
    fn result_reports_measured_recovered_and_quarantine_labels() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.plan_mut().approve();
        app.poll();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        let text = draw(&app, 100, 30);
        assert!(!text.contains("SPACE FREED"), "{text}");
        assert!(!text.contains("Disk space recovered"), "{text}");
        assert!(text.contains("Not reclaimed by moving"), "{text}");
        assert!(text.contains("moved to safety"), "{text}");
        assert!(
            text.contains("Not reclaimed by moving") && text.contains("+488 KiB measured"),
            "{text}"
        );
        assert!(text.contains("measured"), "{text}");
        assert!(text.contains("Items removed: 1"), "{text}");
        assert!(text.contains("Items needing attention: 0"), "{text}");
        assert!(text.contains("4.0 KiB moved to safety"), "{text}");
        assert!(text.contains("Storage before:"), "{text}");
        assert!(text.contains("Storage after:"), "{text}");
        // Primary action is now permanent freeing, and the not-yet-freed
        // state is spelled out (P12).
        assert!(text.contains("Left alone:"), "{text}");
        assert!(text.contains("changed after you confirmed"), "{text}");
        assert!(text.contains("Permanently free disk space"), "{text}");
        assert!(
            text.contains("not been permanently reclaimed yet"),
            "{text}"
        );
    }

    #[test]
    fn why_panel_is_plain_and_returns() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert_eq!(app.view(), crate::tui::app::View::Why);
        let why = draw(&app, 100, 30);
        assert!(why.contains("WHY IS THIS HERE?"), "{why}");
        // Categories lead with OpenCode now; navigate to npm for the
        // safe-clean explanation.
        for _ in 0..3 {
            app.on_key(key(crossterm::event::KeyCode::Char('j')));
        }
        let why = draw(&app, 100, 30);
        assert!(why.contains("Safe to clean"), "{why}");
        assert!(why.contains("safety storage"), "{why}");
        assert!(!why.contains("/home/dev"), "{why}");
        app.on_key(key(crossterm::event::KeyCode::Esc));
        assert_eq!(app.view(), crate::tui::app::View::Overview);

        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert_eq!(app.view(), crate::tui::app::View::Why);
        app.on_key(key(crossterm::event::KeyCode::Esc));
        assert_eq!(app.view(), crate::tui::app::View::Summary);
    }

    #[test]
    fn result_restore_opens_the_quarantine_view() {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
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
        let app = home_with_discovery();
        let text = draw(&app, 40, 12);
        assert!(text.contains("Cleanup opportunities"), "{text}");
        assert!(text.contains("Review"), "{text}");

        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.plan_mut().approve();
        app.poll();
        let text = draw(&app, 40, 12);
        assert!(text.contains("Items removed: 1"), "{text}");
    }

    #[test]
    fn summary_confirmation_and_result_share_the_same_scope() {
        let mut app = grouped_app();
        let overview = draw(&app, 100, 30);
        assert!(overview.contains("Safe to clean"), "{overview}");
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let results = draw(&app, 100, 30);
        assert!(results.contains("CLEANUP SUMMARY"), "{results}");
        assert!(results.contains("npm / Node.js"), "{results}");
        assert!(results.contains("Python caches"), "{results}");
        assert!(results.contains("5.9 KiB"), "{results}");
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        let review = draw(&app, 100, 30);
        assert!(review.contains("[✓]"), "{review}");
        assert!(review.contains("YOUR SELECTION"), "{review}");
        assert!(review.contains("5.9 KiB"), "{review}");
        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..100 {
            app.poll();
            if app.plan().is_confirming() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let confirmation = draw(&app, 100, 30);
        assert!(
            confirmation.contains("Size to clean: 5.9 KiB"),
            "{confirmation}"
        );
        assert!(confirmation.contains("Includes:"), "{confirmation}");
        app.plan_mut().approve();
        app.poll();
        let result = draw(&app, 100, 30);
        assert!(result.contains("Items removed: 3"), "{result}");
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
            "discovery",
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
        confirmation.set_view(crate::tui::app::View::Review);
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
                // Binary size units (KiB/MiB/GiB) are intended
                // user-facing vocabulary since P8.4 unified formatting.
            }
        }
    }

    #[test]
    fn disk_bar_and_opportunities_render_after_a_check() {
        let app = home_with_discovery();
        let text = draw(&app, 100, 30);
        assert!(text.contains("Available:"), "{text}");
        assert!(text.contains("Cleanup opportunities"), "{text}");
        assert!(text.contains("Safe to clean · 4.0 KiB"), "{text}");
        assert!(text.contains('█'), "{text}");
        assert!(text.contains('░'), "{text}");
        for glyph in ['▓', '▒', '▌'] {
            assert!(!text.contains(glyph), "comb glyph {glyph:?} leaked: {text}");
        }

        let narrow = draw(&app, 40, 12);
        assert!(narrow.contains("Cleanup opportunities"), "{narrow}");
        assert!(!narrow.contains('▓'), "{narrow}");
    }

    #[test]
    fn recovery_uses_measured_delta_and_keeps_held_size_distinct() {
        let app = outcome_app();
        let text = draw(&app, 100, 30);
        assert!(text.contains("CLEANUP COMPLETE"), "{text}");
        assert!(text.contains("moved to safety"), "{text}");
        assert!(
            text.contains("Not reclaimed by moving") && text.contains("+488 KiB measured"),
            "{text}"
        );
        assert!(text.contains("488 KiB"), "{text}");
        assert!(text.contains("measured"), "{text}");
        assert!(text.contains("4.0 KiB moved to safety"), "{text}");
        assert!(!text.contains("SPACE FREED"), "{text}");

        let narrow = draw(&app, 40, 12);
        assert!(narrow.contains("Items removed: 1"), "{narrow}");
    }

    #[test]
    fn held_items_are_visible_and_selectable_for_purge_or_restore() {
        let mut app = cleanup_app();
        let home = draw(&app, 100, 30);
        assert!(
            home.contains("safety storage") || home.contains("holding area"),
            "{home}"
        );
        assert!(home.contains("Press r to restore"), "{home}");
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        assert_eq!(app.view(), crate::tui::app::View::Holding);
        let holding = draw(&app, 100, 30);
        assert!(holding.contains("HOLDING AREA"), "{holding}");
        assert!(holding.contains("npm"), "{holding}");
        assert!(holding.contains("Restore"), "{holding}");
        assert!(holding.contains("Permanently remove"), "{holding}");
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        assert_eq!(app.quarantine().selected_ids().len(), 1);
        let selected = draw(&app, 100, 30);
        assert!(selected.contains("[x]"), "{selected}");
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        let confirm = draw(&app, 100, 30);
        assert!(
            confirm.contains("Permanently remove 1 selected item(s)?"),
            "{confirm}"
        );
        assert!(confirm.contains("cannot be undone"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(!app.quarantine().is_confirming_purge());
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        let restore = draw(&app, 100, 30);
        assert!(restore.contains("Put this item back?"), "{restore}");
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(!app.quarantine().is_confirming_restore());
    }

    #[test]
    fn outcome_enter_opens_holding_preselected_and_purge_frees_space() {
        let mut app = outcome_app();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Holding);
        assert_eq!(
            app.quarantine().selected_ids().len(),
            1,
            "this cleanup's held item is preselected"
        );
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        assert!(app.quarantine().is_confirming_purge());
        let confirm = draw(&app, 100, 30);
        assert!(confirm.contains("npm"), "{confirm}");
        assert!(confirm.contains("permanently deleted"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let outcome = app.quarantine().last_purge().expect("purge outcome");
        assert_eq!(outcome.removed.len(), 1);
        assert_eq!(outcome.free_delta(), Some(2048));
        let holding = draw(&app, 100, 30);
        assert!(
            holding.contains("Permanently removed 1 item(s)"),
            "{holding}"
        );
        assert!(holding.contains("Storage reclaimed: 2.0 KiB"), "{holding}");
    }

    #[test]
    fn review_enter_with_empty_plan_shows_explanation_and_keeps_selection() {
        // P13 regression: the user's exact sequence — approve a
        // needs-review item with x, press Review & Continue, the
        // planner accepts nothing, and the app must NOT silently
        // return to the same Review screen.
        let mut app = grouped_app_with(Arc::new(EmptyPlanCleanup));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        // Approve the needs-review node_modules in the npm/Node row.
        let summary = app.cleanup_summary().expect("summary");
        let rows = crate::tui::cleanup_summary::category_rows(&summary);
        let row_index = rows
            .iter()
            .position(|row| row.name == "npm / Node.js")
            .expect("npm/node row");
        app.approve_review_row(row_index);
        assert!(!app.approved_review_ids().is_empty(), "x approval recorded");
        let totals_before = app.selected_totals();
        assert!(totals_before.0 > 0);

        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..200 {
            app.poll();
            if app.plan_failure().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            app.view(),
            crate::tui::app::View::Outcome,
            "empty plan must leave Review for the explanation screen"
        );
        let failure = app.plan_failure().expect("plan failure recorded");
        assert_eq!(failure.selected_bytes, totals_before.0);
        assert_eq!(failure.excluded_bytes, 6_500_000_000);
        let text = draw(&app, 100, 30);
        assert!(text.contains("NOTHING COULD BE CLEANED"), "{text}");
        assert!(text.contains("Planner accepted: 0 B"), "{text}");
        assert!(text.contains("changed since the scan"), "{text}");
        assert!(text.contains("another filesystem"), "{text}");
        // Per-candidate evidence is shown; `d` reveals the technical paths.
        assert!(text.contains("Temporary files"), "{text}");
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert!(app.plan_failure_paths());
        let technical = draw(&app, 100, 30);
        assert!(technical.contains("/home/dev/.cache"), "{technical}");
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert!(!app.plan_failure_paths());

        // Back to Review: selection and approvals preserved.
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        assert!(app.plan_failure().is_none());
        assert_eq!(app.selected_totals(), totals_before);
        assert!(!app.approved_review_ids().is_empty());
    }

    #[test]
    fn review_enter_with_planning_error_shows_the_error() {
        let mut app = grouped_app_with(Arc::new(RecoveryOnlyCleanup));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        app.on_key(key(crossterm::event::KeyCode::Enter));
        for _ in 0..200 {
            app.poll();
            if app.plan_failure().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        let text = draw(&app, 100, 30);
        assert!(text.contains("NOTHING COULD BE CLEANED"), "{text}");
        assert!(text.contains("not available"), "{text}");
    }

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    struct BlockedOpenCodeService;

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    impl crate::tui::opencode::OpenCodeService for BlockedOpenCodeService {
        fn analyze(&self) -> Result<crate::sqlite::ProjectAnalysis, String> {
            Ok(crate::sqlite::ProjectAnalysis {
                database_path: "/home/dev/.local/share/opencode/opencode.db".to_owned(),
                wal_bytes: 17_000_000,
                shm_bytes: 65_536,
                freelist_bytes: 13_000_000,
                sessions_total: 283,
                access: crate::sqlite::AccessReport {
                    active: true,
                    opencode_running: true,
                    processes: vec![crate::sqlite::ProcessInfo {
                        pid: 4242,
                        name: "opencode.exe".to_owned(),
                        start_time: 99,
                        exe: Some("/usr/bin/opencode.exe".to_owned()),
                        holds_database: true,
                        is_opencode: true,
                    }],
                    reasons: vec!["process 4242 has an open handle".to_owned()],
                    ..crate::sqlite::AccessReport::default()
                },
                database_bytes: 8_600_000_000,
                sessions: 0,
                projects: Vec::new(),
            })
        }
        fn cleanup(
            &self,
            _request: crate::sqlite::CleanupRequest,
        ) -> Result<crate::sqlite::CleanupOutcome, String> {
            Err("not reached".to_owned())
        }
    }

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn opencode_blocked_screen_offers_close_and_force_stop() {
        let state = crate::tui::opencode::OpenCodeState::new(
            Arc::new(BlockedOpenCodeService) as Arc<dyn crate::tui::opencode::OpenCodeService>,
            std::path::PathBuf::from("/tmp/b"),
        );
        let mut app = idle_app().with_opencode(state);
        app.on_key(key(crossterm::event::KeyCode::Char('o')));
        for _ in 0..200 {
            app.poll();
            if matches!(
                app.opencode().phase(),
                crate::tui::opencode::Phase::Blocked(_)
            ) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(app.view(), crate::tui::app::View::OpenCode);
        let blocked = draw(&app, 100, 30);
        assert!(blocked.contains("using this database"), "{blocked}");
        assert!(blocked.contains("holding the database open"), "{blocked}");
        assert!(blocked.contains("Close OpenCode safely"), "{blocked}");
        assert!(blocked.contains("force stop"), "{blocked}");

        app.on_key(key(crossterm::event::KeyCode::Char('c')));
        let confirm = draw(&app, 100, 30);
        assert!(confirm.contains("Close OpenCode safely?"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('f')));
        let force = draw(&app, 100, 30);
        assert!(force.contains("Force stop OpenCode?"), "{force}");
        assert!(force.contains("uncommitted work could"), "{force}");
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert_eq!(app.opencode().shutdown_confirm(), None);
        let narrow = draw(&app, 40, 12);
        assert!(narrow.contains("using this database"), "{narrow}");
    }

    #[test]
    fn wide_terminal_uses_available_width() {
        let mut app = home_with_discovery();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        let wide = draw_lines(&app, 200, 40);
        let edge = wide
            .iter()
            .find(|line| line.contains('┘'))
            .expect("selection box edge");
        let edge_x = edge.find('┘').expect("box corner");
        assert!(
            edge_x > 100,
            "selection box should widen past 100 cols at 200: {edge_x} cwd"
        );
        // Overview content column also expands well beyond the old 90 cap.
        let overview = draw(&home_with_discovery(), 200, 40);
        let longest = overview
            .lines()
            .map(|line| line.trim_end().chars().count())
            .max()
            .unwrap_or(0);
        assert!(longest > 120, "content should use wide terminal: {longest}");
    }

    #[test]
    fn zero_move_outcome_is_explicit_and_preserves_selection() {
        let mut app = zero_move_app();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        assert!(app.nothing_was_moved());
        let text = draw(&app, 100, 30);
        assert!(text.contains("NOTHING WAS MOVED"), "{text}");
        assert!(text.contains("no bytes"), "{text}");
        assert!(text.contains("changed after you confirmed"), "{text}");
        assert!(text.contains("Back to review"), "{text}");
        assert!(!text.contains("0 B moved to safety"), "{text}");
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        assert!(app.outcome_details());
        let details = draw(&app, 100, 30);
        assert!(details.contains("EXECUTION DETAILS"), "{details}");
        assert!(details.contains("fingerprint_changed"), "{details}");
        // Enter returns to Review with the selection preserved.
        let before = app.selected_totals();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        assert_eq!(app.selected_totals(), before);
    }

    #[test]
    fn holding_space_toggles_highlighted_item_end_to_end() {
        let mut app = mixed_holding_app();
        assert_eq!(app.view(), crate::tui::app::View::Holding);
        assert_eq!(
            app.quarantine().operations().len(),
            3,
            "manifest has a closed record"
        );
        let initial = draw(&app, 100, 30);
        assert!(initial.contains("2 item(s)"), "{initial}");
        assert!(initial.contains("Selected: 0 item(s) · 0 B"), "{initial}");

        // Space selects the first *held* item (op-a), not the failed record.
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        assert_eq!(
            app.quarantine()
                .selected_ids()
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            vec!["op-a".to_owned()]
        );
        let selected = draw(&app, 100, 30);
        assert!(selected.contains("[x]"), "{selected}");
        assert!(
            selected.contains("Selected: 1 item(s) · 100 B"),
            "{selected}"
        );

        // Space again deselects it.
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        assert!(app.quarantine().selected_ids().is_empty());
        let cleared = draw(&app, 100, 30);
        assert!(cleared.contains("Selected: 0 item(s) · 0 B"), "{cleared}");

        // Navigate and select both items individually.
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        app.on_key(key(crossterm::event::KeyCode::Char('j')));
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        let both = draw(&app, 100, 30);
        assert!(both.contains("Selected: 2 item(s) · 300 B"), "{both}");

        // A selects all held; N clears all held.
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(app.quarantine().selected_ids().is_empty());
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        assert_eq!(app.quarantine().selected_ids().len(), 2);
        assert!(!app.quarantine().selected_ids().contains("op-failed"));
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert!(app.quarantine().selected_ids().is_empty());

        // R restores the highlighted held item only (op-b, highlighted).
        app.on_key(key(crossterm::event::KeyCode::Char('r')));
        assert!(app.quarantine().is_confirming_restore());
        let confirm = draw(&app, 100, 30);
        assert!(confirm.contains("Put this item back?"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_restore().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // P acts only on selected items: select op-a, then P.
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        app.on_key(key(crossterm::event::KeyCode::Char('k')));
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        assert!(app.quarantine().is_confirming_purge());
        let purge_confirm = draw(&app, 100, 30);
        assert!(
            purge_confirm.contains("Permanently remove 1 selected item(s)?"),
            "{purge_confirm}"
        );
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(app.quarantine().last_purge().is_some());
    }

    #[test]
    fn purge_confirm_dispatches_purge_not_restore_and_removes_only_selected() {
        let service = Arc::new(StatefulHolding::new(
            &[("op-a", 100), ("op-b", 200), ("op-c", 300)],
            &[("op-failed", 10)],
        ));
        let mut app = stateful_holding_app(service.clone(), &[]);
        // Select op-b and op-c (highlight starts on op-a).
        app.on_key(key(crossterm::event::KeyCode::Char('j')));
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        app.on_key(key(crossterm::event::KeyCode::Char('j')));
        app.on_key(key(crossterm::event::KeyCode::Char(' ')));
        assert_eq!(app.quarantine().selected_ids().len(), 2);
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        assert!(app.quarantine().is_confirming_purge());
        assert!(!app.quarantine().is_confirming_restore());
        let confirm = draw(&app, 100, 30);
        assert!(
            confirm.contains("Permanently remove 2 selected item(s)?"),
            "{confirm}"
        );
        assert!(
            confirm.contains("Batch permanent removal — exact batch of 2 operations"),
            "{confirm}"
        );
        assert!(confirm.contains("Approval snapshot:"), "{confirm}");
        assert!(
            confirm.contains("op-b") && confirm.contains("op-c"),
            "{confirm}"
        );
        assert!(confirm.contains("original: /home/dev/op-b"), "{confirm}");
        assert!(
            confirm.contains("holding: /data/quarantine/payloads/op-b/item"),
            "{confirm}"
        );
        assert!(confirm.contains("Logical apparent: 500 B"), "{confirm}");
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let outcome = app.quarantine().last_purge().expect("purge outcome");
        assert_eq!(outcome.removed.len(), 2);
        assert_eq!(outcome.removed_bytes, 500);
        assert_eq!(outcome.failures.len(), 0);
        assert!(service.restore_calls.lock().expect("lock").is_empty());
        assert_eq!(
            *service.purge_calls.lock().expect("lock"),
            vec![vec!["op-b".to_owned(), "op-c".to_owned()]]
        );
        // Holding now lists only the failed record + unselected op-a,
        // i.e. op-a is the only held (selectable) item.
        assert_eq!(app.quarantine().held_operations().len(), 1);
        assert_eq!(
            app.quarantine()
                .held_operations()
                .iter()
                .map(|op| op.operation_id.as_str())
                .collect::<Vec<_>>(),
            vec!["op-a"]
        );
        assert!(app.quarantine().selected_ids().is_empty());
        let after = draw(&app, 100, 30);
        assert!(after.contains("1 item(s)"), "{after}");
        assert!(after.contains("Permanently removed 2 item(s)"), "{after}");
    }

    #[test]
    fn purge_partial_success_removes_succeeded_and_keeps_failed_selected() {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 100), ("op-b", 200)], &[]));
        let mut app = stateful_holding_app(service.clone(), &["op-b"]);
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let outcome = app.quarantine().last_purge().expect("outcome");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(app.quarantine().held_operations().len(), 1);
        assert_eq!(
            app.quarantine()
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("op-b")
        );
        assert!(app.quarantine().selected_ids().contains("op-b"));
        let text = draw(&app, 100, 30);
        assert!(text.contains("Permanently removed 1 item(s)"), "{text}");
        assert!(
            text.contains("1 selected item(s) could not be removed"),
            "{text}"
        );
        assert!(text.contains("not the one that was moved"), "{text}");
    }

    #[test]
    fn purge_zero_success_shows_nothing_removed_and_keeps_selection() {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 100), ("op-b", 200)], &[]));
        let mut app = stateful_holding_app(service.clone(), &["op-a", "op-b"]);
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(app.quarantine().held_operations().len(), 2);
        assert_eq!(
            app.quarantine().selected_ids().len(),
            2,
            "selection preserved"
        );
        let text = draw(&app, 100, 30);
        assert!(text.contains("NOTHING WAS PERMANENTLY REMOVED"), "{text}");
        assert!(text.contains("not the one that was moved"), "{text}");
        assert!(text.contains("Selected: 2 item(s) · 300 B"), "{text}");
        assert!(text.contains("No disk space was reclaimed"), "{text}");
        // Error wording must be purge-specific, never restore wording.
        assert!(!text.contains("could not be put back"), "{text}");
    }

    #[test]
    fn purge_reconciled_items_are_reported_not_silent() {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 1024)], &[]));
        *service.reconcile_ids.lock().expect("lock") = vec!["op-a".to_owned()];
        let mut app = stateful_holding_app(service.clone(), &[]);
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let outcome = app.quarantine().last_purge().expect("outcome");
        assert_eq!(outcome.removed, vec!["op-a".to_owned()]);
        assert_eq!(outcome.reconciled.len(), 1);
        let text = draw(&app, 100, 30);
        assert!(text.contains("had changed while held"), "{text}");
        assert!(text.contains("verified"), "{text}");
    }

    #[test]
    fn purge_outcome_reports_active_writers_and_uncertainty() {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 1024)], &[]));
        *service.writers.lock().expect("lock") = vec![4242];
        let service = {
            let mut cloned = StatefulHolding::new(&[("op-a", 1024)], &[]);
            *cloned.writers.lock().expect("lock") = vec![4242];
            cloned.writer_detection_incomplete = true;
            Arc::new(cloned)
        };
        let mut app = stateful_holding_app(service.clone(), &[]);
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let text = draw(&app, 100, 30);
        assert!(
            text.contains("still had files open here (process 4242)"),
            "{text}"
        );
        assert!(text.contains("could not be inspected"), "{text}");
        assert!(text.contains("Permanently removed 1 item(s)"), "{text}");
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
        let overview = draw(&empty, 100, 30);
        assert!(overview.contains("needs safety check"), "{overview}");
        empty.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&empty, 100, 30);
        assert!(text.contains("No safe cleanup found."), "{text}");
        assert!(text.contains("CANNOT CLEAN YET"), "{text}");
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
        assert!(text.contains("Free up space. Stay in control."), "{text}");
        assert!(text.contains("[ ENTER ] Scan my computer"), "{text}");
        assert!(text.contains("Cleanup opportunities"), "{text}");
        assert!(text.contains("Not scanned"), "{text}");
        assert!(text.contains("d details"), "{text}");
        assert!(text.contains("Your disk:"), "{text}");
    }

    #[test]
    fn scanning_state_is_clearly_labelled() {
        let text = draw(&scanning_app(), 110, 32);
        assert!(text.contains("SCANNING YOUR DISK"), "{text}");
        assert!(text.contains("This only looks"), "{text}");
        assert!(text.contains("Scanning…"), "{text}");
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
        assert!(text.contains("SCAN COULD NOT FINISH"), "{text}");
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

    #[test]
    fn guided_states_render_at_the_full_size_matrix() {
        for (width, height) in [(120_u16, 40_u16), (100, 30), (80, 24), (40, 12)] {
            let before = draw(&idle_app(), width, height);
            assert!(before.contains("Cleanup opportunities"), "{width}x{height}");
            assert!(before.contains("Scan my computer"), "{width}x{height}");

            let checking = draw(&pending_app(), width, height);
            assert!(checking.contains("SCANNING YOUR DISK"), "{width}x{height}");
            assert!(checking.contains("Scanning…"), "{width}x{height}");

            let overview = draw(&home_with_discovery(), width, height);
            assert!(overview.contains("Safe to clean"), "{width}x{height}");
            assert!(overview.contains("Review"), "{width}x{height}");

            let mut results_app = home_with_discovery();
            results_app.on_key(key(crossterm::event::KeyCode::Enter));
            let results = draw(&results_app, width, height);
            assert!(results.contains("CLEANUP SUMMARY"), "{width}x{height}");
            assert!(results.contains("space recovery"), "{width}x{height}");

            let mut review_app = home_with_discovery();
            review_app.on_key(key(crossterm::event::KeyCode::Enter));
            review_app.on_key(key(crossterm::event::KeyCode::Enter));
            let review = draw(&review_app, width, height);
            assert!(
                review.contains("REVIEW WHAT WILL BE CLEANED"),
                "{width}x{height}"
            );
            assert!(review.contains("YOUR SELECTION"), "{width}x{height}");

            let nothing = draw(&zero_app(), width, height);
            assert!(
                nothing.contains("needs safety check") || nothing.contains("Checking"),
                "{width}x{height}"
            );

            let held = draw(&cleanup_app(), width, height);
            assert!(
                held.contains("safety storage") || held.contains("holding area"),
                "{width}x{height}"
            );

            let outcome = draw(&outcome_app(), width, height);
            assert!(outcome.contains("CLEANUP COMPLETE"), "{width}x{height}");
            assert!(outcome.contains("Items removed"), "{width}x{height}");
        }
    }

    #[test]
    fn recovery_and_holding_share_the_content_column() {
        for (width, height) in [(100_u16, 30_u16), (80, 24)] {
            let app = outcome_app();
            let lines = draw_lines(&app, width, height);
            let title_x = leading_spaces(
                lines
                    .iter()
                    .find(|line| {
                        line.contains("CLEANUP COMPLETE") || line.contains("CLEANUP NEEDS")
                    })
                    .expect("result title"),
            );
            let cleaned = lines
                .iter()
                .find(|line| line.contains("Items removed:"))
                .expect("cleaned line");
            assert_eq!(leading_spaces(cleaned), title_x);
            let action = lines
                .iter()
                .find(|line| line.contains("Permanently free disk space"))
                .expect("result action");
            assert_eq!(leading_spaces(action), title_x);
            for line in &lines {
                assert_eq!(line.chars().count(), usize::from(width));
            }
        }
    }

    fn pending_app() -> App {
        let mut app = idle_app();
        app.start_scan();
        app
    }

    fn outcome_app() -> App {
        let mut app = home_with_discovery();
        app.plan_mut().build_and_wait(&discovery_report(), None);
        app.plan_mut().request_execution();
        app.plan_mut().approve();
        app.poll();
        assert_eq!(app.view(), crate::tui::app::View::Outcome);
        app
    }

    fn leading_spaces(line: &str) -> usize {
        line.chars()
            .take_while(|character| *character == ' ')
            .count()
    }

    #[test]
    fn guided_layout_is_left_anchored_at_the_margin() {
        for (width, height) in [(120_u16, 40_u16), (100, 30), (80, 24), (40, 12)] {
            let mut results = home_with_discovery();
            results.on_key(key(crossterm::event::KeyCode::Enter));
            let mut review = home_with_discovery();
            review.on_key(key(crossterm::event::KeyCode::Enter));
            review.on_key(key(crossterm::event::KeyCode::Enter));
            for (name, app) in [
                ("results", results),
                ("review", review),
                ("recovery", outcome_app()),
            ] {
                for line in draw_lines(&app, width, height) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let x = leading_spaces(&line);
                    assert!(
                        x == usize::from(super::CONTENT_MARGIN)
                            || x == usize::from(super::CONTENT_MARGIN) + 2,
                        "{name} {width}x{height}: first char at {x}: {line:?}"
                    );
                }
            }
            for app in
                vec![table_summary_app(), zero_app(), cleanup_app(), idle_app()].into_boxed_slice()
            {
                for line in draw_lines(&app, width, height) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let x = leading_spaces(&line);
                    assert!(
                        x >= usize::from(super::CONTENT_MARGIN)
                            && x <= usize::from(super::CONTENT_MARGIN) + 1,
                        "overview {width}x{height}: first char at {x}: {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn review_selection_only_allows_safe_rows() {
        let mut app = table_summary_app();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        app.on_key(key(crossterm::event::KeyCode::Enter));
        assert_eq!(app.view(), crate::tui::app::View::Review);
        let (bytes, items) = app.selected_totals();
        assert!(bytes > 0 && items > 0);
        app.on_key(key(crossterm::event::KeyCode::Char('n')));
        assert_eq!(app.selected_totals(), (0, 0));
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        assert_eq!(app.selected_totals(), (bytes, items));

        let summary = app.cleanup_summary().expect("summary");
        let rows = crate::tui::cleanup_summary::category_rows(&summary);
        let attention_only = rows
            .iter()
            .position(|row| !row.has_safe() && row.needs_attention())
            .expect("checking-only row");
        let before = app.selected_totals();
        app.toggle_review_row(attention_only);
        assert_eq!(app.selected_totals(), before);
        // The refusal explains itself instead of silently doing nothing.
        let notice = app.notice().expect("protected toggle explains itself");
        assert!(
            notice.contains("Kept safe") || notice.contains("need checking"),
            "{notice}"
        );
        // The selection screen shows every category row (never a blank
        // screen), with obvious navigation in the footer.
        let text = draw(&app, 100, 30);
        for name in [
            "npm / Node.js",
            "Python caches",
            "Temporary files",
            "OpenCode",
            "Claude Code",
            "Other",
        ] {
            assert!(text.contains(name), "row {name} missing: {text}");
        }
        assert!(text.contains("REVIEW WHAT WILL BE CLEANED"), "{text}");
        assert!(text.contains("j/k"), "footer navigation hint: {text}");
        assert!(text.contains("space safe"), "{text}");
        assert!(text.contains("x needs review"), "{text}");
    }

    #[test]
    fn opencode_and_claude_are_attention_not_recovery() {
        let mut app = table_summary_app();
        app.on_key(key(crossterm::event::KeyCode::Enter));
        let text = draw(&app, 100, 30);
        let opencode = text
            .lines()
            .find(|line| line.contains("OpenCode"))
            .expect("OpenCode row");
        assert!(
            opencode.contains("This feature is not included in this version"),
            "{opencode}"
        );
        assert!(
            !opencode.contains("GB"),
            "protected data must not claim size: {opencode}"
        );
        let claude = text
            .lines()
            .find(|line| line.contains("Claude Code"))
            .expect("Claude row");
        assert!(claude.contains("needs safety check"), "{claude}");
        assert!(!text.contains("OpenCode database"), "{text}");
    }

    /// Every blocked condition must have a specific, honest explanation.
    ///
    /// Only a proven-safe status may read as clear; the old generic
    /// "Not verified" must not survive for any specific condition.
    #[test]
    fn opencode_status_labels_are_honest() {
        use crate::tui::app::{OpenCodeBlocked, OpenCodeProbe, OpenCodeStatus};

        let checked = OpenCodeStatus {
            supported: true,
            available: true,
            probe: OpenCodeProbe::Checked(None),
            size: Some(8_600_000_000),
        };

        let cases = [
            (
                OpenCodeBlocked::Checking,
                "Checking whether OpenCode is fully closed",
                "Checking",
                "Checking whether OpenCode is fully closed.",
            ),
            (
                OpenCodeBlocked::ProcessRunning,
                "OpenCode is running — kept safe",
                "Running",
                "OpenCode is still running. Close it, then check again.",
            ),
            (
                OpenCodeBlocked::BackgroundProcess,
                "In use — a background process has the database open",
                "In use",
                "A background process is still using the database.",
            ),
            (
                OpenCodeBlocked::DatabaseLocked,
                "The database is still locked",
                "Locked",
                "The database is still locked.",
            ),
            (
                OpenCodeBlocked::JournalPresent,
                "A recovery journal is still present",
                "Recovery pending",
                "A recovery journal is still present. The database may not have closed cleanly.",
            ),
            (
                OpenCodeBlocked::Unverified,
                "Could not verify — see details",
                "Could not verify",
                "CleanForge could not verify that the database is safe.",
            ),
        ];
        for (blocked, wide, narrow, message) in cases {
            let status = OpenCodeStatus {
                probe: OpenCodeProbe::Checked(Some(blocked)),
                ..checked
            };
            let wide_label = super::opencode_attention_label(status, 80)
                .unwrap_or_else(|| panic!("{blocked:?} must raise a label"))
                .0;
            assert_eq!(wide_label, wide, "{blocked:?}");
            assert_ne!(wide_label, "Not verified", "{blocked:?}");
            assert_eq!(
                super::opencode_attention_label(status, 40)
                    .unwrap_or_else(|| panic!("{blocked:?} must raise a label"))
                    .0,
                narrow,
                "{blocked:?}"
            );
            assert_eq!(super::opencode_message(status), message, "{blocked:?}");
        }

        let unsupported = OpenCodeStatus::default();
        assert_eq!(
            super::opencode_attention_label(unsupported, 80)
                .expect("unsupported label")
                .0,
            "This feature is not included in this version"
        );

        let missing = OpenCodeStatus {
            supported: true,
            available: false,
            probe: OpenCodeProbe::Unchecked,
            size: None,
        };
        assert!(
            super::opencode_attention_label(missing, 80).is_none(),
            "a missing database is not a safety alarm"
        );
        assert_eq!(
            super::opencode_message(missing),
            "The OpenCode database was not found."
        );
    }

    /// A finished probe reports its verdict; a probe that never ran claims
    /// nothing about the database.
    #[test]
    fn opencode_probe_verdicts_are_explicit() {
        use crate::tui::app::{OpenCodeProbe, OpenCodeStatus};

        let safe = OpenCodeStatus {
            supported: true,
            available: true,
            probe: OpenCodeProbe::Checked(None),
            size: Some(8_600_000_000),
        };
        assert!(
            super::opencode_attention_label(safe, 80).is_none(),
            "a proven-safe status must not raise an alarm"
        );
        assert_eq!(
            super::opencode_clear_label(safe, 80)
                .expect("a proven-safe probe reports its result")
                .0,
            "Fully closed"
        );
        assert_eq!(
            super::opencode_clear_label(safe, 40)
                .expect("narrow label")
                .0,
            "Closed"
        );
        assert!(
            super::opencode_message(safe).contains("not running"),
            "{}",
            super::opencode_message(safe)
        );

        let unchecked = OpenCodeStatus {
            supported: true,
            available: true,
            probe: OpenCodeProbe::Unchecked,
            size: None,
        };
        assert!(
            super::opencode_attention_label(unchecked, 80).is_none(),
            "an unchecked database raises no alarm"
        );
        assert!(
            super::opencode_clear_label(unchecked, 80).is_none(),
            "an unchecked database must not be reported as closed"
        );
        assert_eq!(
            super::opencode_message(unchecked),
            "No safety check has run for this database yet."
        );
    }

    /// `t check again` is prepended only when a recheck is actually offered.
    #[test]
    fn recheck_hint_is_prepended_only_when_offered() {
        assert_eq!(
            super::with_recheck("d details   ·   ? help", false),
            "d details   ·   ? help"
        );
        assert_eq!(
            super::with_recheck("d details   ·   ? help", true),
            "t check again   ·   d details   ·   ? help"
        );
        assert_eq!(
            super::with_recheck("S rescan · d details · ? help", true),
            "t check again · S rescan · d details · ? help"
        );
    }

    /// A specific safety condition is visible before anything is scanned, and
    /// a proven-safe status reads as a result rather than as an alarm or as
    /// "not scanned".
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn opencode_safety_condition_outranks_not_scanned() {
        use crate::tui::app::{OpenCodeBlocked, OpenCodeProbe, OpenCodeStatus};

        let mut app = idle_app();
        let open_code = crate::tui::cleanup_summary::category_rows(
            &crate::tui::cleanup_summary::CleanupSummary::default(),
        )
        .into_iter()
        .find(|row| row.name == "OpenCode")
        .expect("OpenCode row");

        app.set_opencode_probe_for_test(
            OpenCodeStatus {
                supported: true,
                available: true,
                probe: OpenCodeProbe::Checked(Some(OpenCodeBlocked::DatabaseLocked)),
                size: None,
            },
            vec!["SQLite lock held on opencode.db".to_owned()],
        );
        let (label, _) = super::overview_status(&app, &open_code, false, 110);
        assert_eq!(
            label, "The database is still locked",
            "a blocker outranks the scan placeholder"
        );
        assert_ne!(label, "Not verified");
        assert!(draw(&app, 110, 32).contains("t check again"));

        app.set_opencode_probe_for_test(
            OpenCodeStatus {
                supported: true,
                available: true,
                probe: OpenCodeProbe::Checked(None),
                size: None,
            },
            Vec::new(),
        );
        let (label, _) = super::overview_status(&app, &open_code, false, 110);
        assert_eq!(
            label, "Fully closed",
            "a proven-safe probe must report its result"
        );
        assert_ne!(label, "Not scanned");
        assert_ne!(label, "Not verified");
        assert!(
            app.opencode_status().recheckable(),
            "OpenCode can start again, so a recheck stays offered"
        );

        // Before any probe there is no verdict, so the row falls back to the
        // ordinary scan placeholder instead of claiming a database state.
        app.set_opencode_probe_for_test(
            OpenCodeStatus {
                supported: true,
                available: true,
                probe: OpenCodeProbe::Unchecked,
                size: None,
            },
            Vec::new(),
        );
        let (label, _) = super::overview_status(&app, &open_code, false, 110);
        assert_eq!(label, "Not scanned");
        let (label, _) = super::overview_status(&app, &open_code, true, 110);
        assert_ne!(label, "Fully closed", "an unchecked probe claims nothing");
    }

    /// The exact probe diagnostics stay in the secondary Details/Why view.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn why_panel_keeps_exact_probe_diagnostics() {
        use crate::tui::app::{OpenCodeBlocked, OpenCodeStatus, View};
        use crossterm::event::KeyCode;

        let mut app = home_with_discovery();
        app.set_opencode_probe_for_test(
            OpenCodeStatus {
                supported: true,
                available: true,
                probe: crate::tui::app::OpenCodeProbe::Checked(Some(
                    OpenCodeBlocked::BackgroundProcess,
                )),
                size: Some(4_096),
            },
            vec!["process 7 has an open handle on /data/opencode.db".to_owned()],
        );
        app.on_key(key(KeyCode::Char('d')));
        assert_eq!(app.view(), View::Why);

        let summary = app.cleanup_summary().expect("discovery summary");
        let rows = crate::tui::cleanup_summary::category_rows(&summary);
        let open_code = rows
            .iter()
            .position(|row| row.name == "OpenCode")
            .expect("OpenCode row");
        for _ in 0..open_code {
            app.on_key(key(KeyCode::Char('j')));
        }

        let text = draw(&app, 110, 32);
        assert!(text.contains("WHY IS THIS HERE?"), "{text}");
        assert!(
            text.contains("A background process is still using the database."),
            "{text}"
        );
        assert!(text.contains("DETAILS"), "{text}");
        assert!(
            text.contains("process 7 has an open handle on /data/opencode.db"),
            "{text}"
        );
        assert!(text.contains("t check again"), "{text}");
        assert!(!text.contains("Not verified"), "{text}");
    }

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn opencode_screen_explains_unavailable_feature() {
        let mut app = idle_app().with_opencode(crate::tui::opencode::OpenCodeState::unavailable());
        app.on_key(key(crossterm::event::KeyCode::Char('o')));
        for _ in 0..100 {
            app.poll();
            if !app.opencode().is_busy() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let text = draw(&app, 100, 30);
        assert!(text.contains("OPENCODE CLEANUP"), "{text}");
        assert!(
            text.contains("This feature is not included in this version"),
            "{text}"
        );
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
        let mut results_one = home_with_discovery();
        results_one.on_key(key(crossterm::event::KeyCode::Enter));
        let overview_several = table_summary_app();
        let mut why = table_summary_app();
        why.on_key(key(crossterm::event::KeyCode::Char('d')));
        let mut results_several = table_summary_app();
        results_several.on_key(key(crossterm::event::KeyCode::Enter));
        let mut review_app = table_summary_app();
        review_app.on_key(key(crossterm::event::KeyCode::Enter));
        review_app.on_key(key(crossterm::event::KeyCode::Enter));
        let mut nothing_results = zero_app();
        nothing_results.on_key(key(crossterm::event::KeyCode::Enter));
        let mut confirmation = home_with_discovery();
        confirmation
            .plan_mut()
            .build_and_wait(&discovery_report(), None);
        confirmation.plan_mut().request_execution();
        confirmation.set_view(crate::tui::app::View::Review);
        let result = outcome_app();
        let mut held = cleanup_app();
        held.on_key(key(crossterm::event::KeyCode::Char('r')));
        let mut advanced = idle_app();
        advanced.enter_advanced();
        let new_states: Vec<(&str, App)> = vec![
            ("first-run", idle_app()),
            ("checking", pending_app()),
            ("overview-one", home),
            ("overview-several", overview_several),
            ("results-one", results_one),
            ("results-several", results_several),
            ("review", review_app),
            ("why", why),
            ("nothing-safe", zero_app()),
            ("nothing-safe-results", nothing_results),
            ("confirmation", confirmation),
            ("recovery", result),
            ("holding-area", held),
            ("advanced-overview", advanced),
        ];
        for (name, app) in new_states {
            for (width, height) in [(120_u16, 40_u16), (100, 30), (80, 24), (40, 12)] {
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

    #[test]
    fn ai_wizard_settings_and_agent_screens_render_without_secrets() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(false, None);
        let mut app = idle_app().with_ai(
            Box::new(fake),
            paths,
            crate::agent::config::AiSettings::default(),
        );
        // Wizard intro and key screens at several sizes.
        app.start_ai_setup();
        for (width, height) in [(120_u16, 40_u16), (80, 24), (40, 12)] {
            let text = draw(&app, width, height);
            assert!(text.contains("Connect AI"), "{width}x{height}: {text}");
            assert!(text.contains("skip for now"), "{width}x{height}: {text}");
        }
        let press = |app: &mut App, code: KeyCode| {
            app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
        };
        press(&mut app, KeyCode::Enter);
        for character in "sk-or-v1-renderkey".chars() {
            press(&mut app, KeyCode::Char(character));
        }
        let text = draw(&app, 100, 30);
        assert!(text.contains("Your OpenRouter API key"), "{text}");
        assert!(
            !text.contains("renderkey"),
            "the typed key must be masked: {text}"
        );
        press(&mut app, KeyCode::Enter);
        app.poll();
        let text = draw(&app, 100, 30);
        assert!(text.contains("Connection successful"), "{text}");
        // Skip out of the wizard and open AI settings.
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('s'));
        assert!(app.ai_setup().is_none());
        press(&mut app, KeyCode::Char('m'));
        let text = draw(&app, 100, 30);
        assert!(text.contains("AI settings"), "{text}");
        assert!(text.contains("Not connected"), "{text}");
        assert!(text.contains("Muse Ember 1.1"), "{text}");
        assert!(text.contains("Nemotron 3.5 Super VL"), "{text}");
        // Agent screen idle state.
        app.set_view(crate::tui::app::View::Agent);
        let text = draw(&app, 100, 30);
        assert!(text.contains("Check My Computer"), "{text}");
        assert!(!text.contains("renderkey"), "no secret anywhere: {text}");
    }

    #[test]
    fn ai_settings_long_failure_message_renders_without_overflow() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(true, Some("sk-or-v1-stored"));
        fake.set_test_outcome(crate::agent::provider::ConnectionOutcome::Failed(
            "y".repeat(600),
        ));
        let ai = crate::agent::config::AiSettings {
            setup: crate::agent::config::SetupState::Connected,
            ..crate::agent::config::AiSettings::default()
        };
        let mut app = idle_app().with_ai(Box::new(fake), paths, ai);
        app.on_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        assert_eq!(app.view(), crate::tui::app::View::AiSettings);
        app.on_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        app.poll();
        for (width, height) in [(40_u16, 12_u16), (100, 30)] {
            let text = draw(&app, width, height);
            assert!(text.contains("AI settings"), "{width}x{height}: {text}");
            assert!(
                text.contains("Connection failed"),
                "{width}x{height}: {text}"
            );
            assert!(
                !text.contains(&"y".repeat(200)),
                "{width}x{height}: untruncated error overflowed: {text}"
            );
        }
    }

    #[test]
    fn ai_settings_shows_shared_status_and_per_model_availability() {
        use crate::agent::provider::ModelAvailability;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(true, Some("sk-or-v1-stored"));
        fake.set_test_models(vec![
            crate::tui::agent::FakeAgentService::probe(
                crate::agent::config::MODEL_CHOICES[0].id,
                ModelAvailability::Available,
            ),
            crate::tui::agent::FakeAgentService::probe(
                crate::agent::config::MODEL_CHOICES[1].id,
                ModelAvailability::Unavailable,
            ),
        ]);
        let ai = crate::agent::config::AiSettings {
            setup: crate::agent::config::SetupState::Connected,
            ..crate::agent::config::AiSettings::default()
        };
        let mut app = idle_app().with_ai(Box::new(fake), paths, ai);
        app.on_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        app.on_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        app.poll();
        let text = draw(&app, 100, 30);
        assert!(text.contains("Connected"), "{text}");
        assert!(text.contains("API key:"), "{text}");
        assert!(text.contains("Saved"), "{text}");
        assert!(text.contains("Muse Ember 1.1"), "{text}");
        assert!(text.contains("Nemotron 3.5 Super VL"), "{text}");
        assert!(text.contains("Available"), "{text}");
        assert!(text.contains("Unavailable"), "{text}");
        // Global status stays connected despite one unavailable model.
        assert!(!text.contains("Not connected"), "{text}");
    }

    #[allow(clippy::too_many_lines)] // one scripted run exercised at every size
    #[test]
    fn agent_result_spec_renders_at_minimum_and_large_sizes() {
        use crate::tui::agent::AgentService as _;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use std::sync::Arc;
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(true, Some("sk-or-v1-stored"));
        fake.push_script(Arc::new(|run| {
            let report = crate::agent::report::AgentReport {
                run,
                task: "Investigate".to_owned(),
                model: "meta/muse-ember-1.1:free".to_owned(),
                summary: "The npm cache is large and safe to review via the planner.".to_owned(),
                findings: vec![crate::agent::report::Finding {
                    title: "Large npm cache".to_owned(),
                    status: crate::agent::report::FindingStatus::NeedsInvestigation,
                    detail: "Generated cache grew over time.".to_owned(),
                    evidence: vec!["type: folder".to_owned()],
                    root_cause_confidence: crate::agent::report::Confidence::High,
                    recommended_next_action: "Review in CleanForge.".to_owned(),
                    cleanup_blocked: false,
                    cleanup_blocked_reason: None,
                    status_corrected: false,
                }],
                status: crate::agent::report::ResultStatus::NeedsInvestigation,
                next_action: "Open the review.".to_owned(),
                stop: crate::agent::conditions::StopReason::Completed,
                steps: 2,
                usage: crate::agent::usage::RunUsage::default(),
                duration_ms: 65_000,
                started_unix_ms: 0,
                parse_ok: true,
                raw_final_text: String::new(),
                evidence: vec![crate::agent::report::EvidenceEntry {
                    tool: "fs_stat".to_owned(),
                    text: "type: folder".to_owned(),
                }],
                final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
            };
            (
                vec![
                    crate::agent::events::AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: "meta/muse-ember-1.1:free".to_owned(),
                    },
                    crate::agent::events::AgentEvent::RunCompleted {
                        run,
                        report: report.clone(),
                    },
                ],
                report,
            )
        }));
        let job = crate::tui::agent::AgentJob {
            task: "Investigate".to_owned(),
            context: String::new(),
            model: "meta/muse-ember-1.1:free".to_owned(),
            model_label: "Muse Ember 1.1".to_owned(),
            has_reviewable_candidates: true,
            max_tokens_per_request: None,
            pricing: None,
            roots: Vec::new(),
            opencode_database: None,
        };
        let session = fake.start(job).expect("start");
        let ai = crate::agent::config::AiSettings {
            setup: crate::agent::config::SetupState::Connected,
            ..crate::agent::config::AiSettings::default()
        };
        let mut app = idle_app().with_ai(Box::new(fake), paths, ai);
        app.agent_run_mut()
            .attach(session, "Investigate", "Muse Ember 1.1");
        for _ in 0..200 {
            app.poll();
            if app.agent_run().report().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(app.agent_run().ui_spec().is_some());
        app.set_view(crate::tui::app::View::Agent);
        for (width, height) in [(40_u16, 12_u16), (100, 30)] {
            let text = draw(&app, width, height);
            assert!(
                text.contains("Some items need checking first"),
                "{width}x{height}: {text}"
            );
            assert!(text.contains("Needs checking"), "{width}x{height}: {text}");
        }
        let text = draw(&app, 100, 30);
        assert!(text.contains("Large npm cache"), "{text}");
        // Default view hides raw tool detail; disk card comes from the
        // measured volume fixture (300 GiB used, 190 GiB available).
        let text = draw(&app, 100, 30);
        assert!(text.contains("61.2% used"), "{text}");
        assert!(
            !text.contains("fs_stat"),
            "raw tool names stay hidden: {text}"
        );
        // Simple Mode stays single-column at every width; the disk card
        // precedes the finding without sharing its row.
        let wide = draw_lines(&app, 140, 40);
        let disk_row = wide
            .iter()
            .position(|row| row.contains("Disk space"))
            .expect("disk card");
        let finding_row = wide
            .iter()
            .position(|row| row.contains("Large npm cache"))
            .expect("finding card");
        assert!(disk_row < finding_row, "disk before findings: {wide:?}");
        assert!(
            !wide
                .iter()
                .any(|row| row.contains("Disk space") && row.contains("Large npm cache")),
            "simple mode must not force two columns: {wide:?}"
        );
        // Technical Mode (expanded) uses two columns at wide widths.
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        let technical = draw_lines(&app, 140, 40);
        assert!(
            technical
                .iter()
                .any(|row| row.contains("Disk space") && row.contains("Large npm cache")),
            "two-column row missing in technical mode at 140: {technical:?}"
        );
        app.on_key(key(crossterm::event::KeyCode::Char('d')));
        let narrow = draw_lines(&app, 40, 12);
        assert!(
            !narrow
                .iter()
                .any(|row| row.contains("Disk space") && row.contains("Large npm cache")),
            "columns must stack at 40: {narrow:?}"
        );
        // Details expand finding detail + tool evidence; j scrolls safely.
        app.on_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
        app.on_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        app.on_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        let text = draw(&app, 100, 30);
        assert!(text.contains("Generated cache grew"), "{text}");
        assert!(text.contains("fs_stat"), "{text}");
        assert!(text.contains("Recommended next action"), "{text}");
    }

    #[test]
    fn processing_screen_animates_then_transitions_to_the_result() {
        use crate::tui::agent::AgentService as _;
        use std::sync::Arc;
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(true, Some("sk-or-v1-stored"));
        fake.push_script(Arc::new(|run| {
            let report = crate::agent::report::AgentReport {
                run,
                task: "Investigate".to_owned(),
                model: "meta/muse-ember-1.1:free".to_owned(),
                summary: "Done.".to_owned(),
                findings: Vec::new(),
                status: crate::agent::report::ResultStatus::CannotVerify,
                next_action: String::new(),
                stop: crate::agent::conditions::StopReason::Completed,
                steps: 1,
                usage: crate::agent::usage::RunUsage::default(),
                duration_ms: 5,
                started_unix_ms: 0,
                parse_ok: true,
                raw_final_text: String::new(),
                evidence: Vec::new(),
                final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
            };
            (
                vec![
                    crate::agent::events::AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: "meta/muse-ember-1.1:free".to_owned(),
                    },
                    crate::agent::events::AgentEvent::Progress {
                        run,
                        step: 1,
                        message: "Asking the AI to investigate".to_owned(),
                    },
                    crate::agent::events::AgentEvent::RunCompleted {
                        run,
                        report: report.clone(),
                    },
                ],
                report,
            )
        }));
        let job = crate::tui::agent::AgentJob {
            task: "Investigate".to_owned(),
            context: String::new(),
            model: "meta/muse-ember-1.1:free".to_owned(),
            model_label: "Muse Ember 1.1".to_owned(),
            has_reviewable_candidates: false,
            max_tokens_per_request: None,
            pricing: None,
            roots: Vec::new(),
            opencode_database: None,
        };
        let session = fake.start(job).expect("start");
        let ai = crate::agent::config::AiSettings {
            setup: crate::agent::config::SetupState::Connected,
            ..crate::agent::config::AiSettings::default()
        };
        let mut app = idle_app().with_ai(Box::new(fake), paths, ai);
        app.agent_run_mut()
            .attach(session, "Investigate", "Muse Ember 1.1");
        app.set_view(crate::tui::app::View::Agent);
        // While running (before any poll), the processing screen shows:
        // the animated spinner glyphs, a truthful heading, metrics
        // panel, and a truthful cancel footer — at wide and narrow sizes.
        for (width, height) in [(40_u16, 12_u16), (100, 30), (140, 40)] {
            let text = draw(&app, width, height);
            assert!(
                ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
                    .iter()
                    .any(|frame| text.contains(*frame)),
                "compact braille spinner at {width}x{height}: {text}"
            );
            assert!(
                !text.contains("██"),
                "no oversized spinner blocks at {width}x{height}: {text}"
            );
            assert!(
                text.contains("Analyzing storage"),
                "{width}x{height}: {text}"
            );
            assert!(text.contains("Cancel"), "{width}x{height}: {text}");
            assert!(
                !text.contains("Investigation Results"),
                "result must not show while running: {text}"
            );
        }
        // Finish: polling transitions to the result; the spinner is gone.
        for _ in 0..200 {
            app.poll();
            if app.agent_run().report().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(app.agent_run().report().is_some());
        app.set_view(crate::tui::app::View::Agent);
        let text = draw(&app, 100, 30);
        assert!(text.contains("Your computer is already clean"), "{text}");
        assert!(!text.contains("Cancel the check"), "{text}");
    }

    #[test]
    fn agent_result_shows_planner_recovery_card_from_the_summary() {
        use crate::tui::agent::AgentService as _;
        use std::sync::Arc;
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = crate::metadata::MetadataPaths::new(dir.path()).expect("paths");
        let fake = crate::tui::agent::FakeAgentService::new(true, Some("sk-or-v1-stored"));
        fake.push_script(Arc::new(|run| {
            let report = crate::agent::report::AgentReport {
                run,
                task: "Investigate".to_owned(),
                model: "meta/muse-ember-1.1:free".to_owned(),
                summary: "Caches found.".to_owned(),
                findings: Vec::new(),
                status: crate::agent::report::ResultStatus::SafeToReview,
                next_action: "Review the safe items.".to_owned(),
                stop: crate::agent::conditions::StopReason::Completed,
                steps: 1,
                usage: crate::agent::usage::RunUsage::default(),
                duration_ms: 5,
                started_unix_ms: 0,
                parse_ok: true,
                raw_final_text: String::new(),
                evidence: Vec::new(),
                final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
            };
            (
                vec![
                    crate::agent::events::AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: "meta/muse-ember-1.1:free".to_owned(),
                    },
                    crate::agent::events::AgentEvent::RunCompleted {
                        run,
                        report: report.clone(),
                    },
                ],
                report,
            )
        }));
        let job = crate::tui::agent::AgentJob {
            task: "Investigate".to_owned(),
            context: String::new(),
            model: "meta/muse-ember-1.1:free".to_owned(),
            model_label: "Muse Ember 1.1".to_owned(),
            has_reviewable_candidates: true,
            max_tokens_per_request: None,
            pricing: None,
            roots: Vec::new(),
            opencode_database: None,
        };
        let session = fake.start(job).expect("start");
        let ai = crate::agent::config::AiSettings {
            setup: crate::agent::config::SetupState::Connected,
            ..crate::agent::config::AiSettings::default()
        };
        // grouped_app carries a discovery report with planner-safe items;
        // finishing the run enriches the spec with the recovery card.
        let mut app = grouped_app().with_ai(Box::new(fake), paths, ai);
        app.agent_run_mut()
            .attach(session, "Investigate", "Muse Ember 1.1");
        for _ in 0..200 {
            app.poll();
            if app.agent_run().report().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        app.set_view(crate::tui::app::View::Agent);
        let text = draw(&app, 100, 30);
        assert!(text.contains("SPACE YOU CAN RECOVER"), "{text}");
        assert!(text.contains("available from safe cleanup"), "{text}");
        assert!(text.contains("npm / Node.js"), "{text}");
        assert!(text.contains("review & clean"), "{text}");
    }

    fn forced_outcome_app(outcome: crate::quarantine::PurgeOutcome) -> (App, Arc<StatefulHolding>) {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 1024)], &[]));
        *service.forced_outcome.lock().expect("lock") = Some(outcome);
        let mut app = stateful_holding_app(service.clone(), &[]);
        app.on_key(key(crossterm::event::KeyCode::Char('a')));
        app.on_key(key(crossterm::event::KeyCode::Char('p')));
        app.on_key(key(crossterm::event::KeyCode::Char('y')));
        for _ in 0..100 {
            app.poll();
            if app.quarantine().last_purge().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(app.quarantine().last_purge().is_some(), "outcome rendered");
        (app, service)
    }

    #[test]
    fn purge_ui_partial_deletion_reports_accounting_not_success() {
        let outcome = crate::quarantine::PurgeOutcome {
            removed: Vec::new(),
            removed_bytes: 0,
            free_before: Some(10_000),
            free_after: Some(12_500),
            failures: vec![crate::quarantine::PurgeFailure {
                operation_id: "op-a".to_owned(),
                reason: "partial deletion: permission denied".to_owned(),
                partial: true,
                payload_remains: true,
                remaining_bytes: Some(1024),
                deleted_bytes: 2048,
            }],
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        let (app, _) = forced_outcome_app(outcome);
        let text = draw(&app, 100, 30);
        assert!(text.contains("REMOVAL DID NOT COMPLETE"), "{text}");
        assert!(
            text.contains(
                "No item was fully removed; 2.0 KiB apparent was deleted before stopping"
            ),
            "{text}"
        );
        assert!(text.contains("1.0 KiB apparent still stored"), "{text}");
        assert!(text.contains("Storage reclaimed: 2.4 KiB"), "{text}");
        assert!(!text.contains("Permanently removed"), "{text}");
        assert!(!text.contains("nothing was removed"), "{text}");
    }

    #[test]
    fn purge_ui_manifest_finalization_failure_is_not_success() {
        let outcome = crate::quarantine::PurgeOutcome {
            removed: Vec::new(),
            removed_bytes: 0,
            free_before: Some(10_000),
            free_after: Some(10_000),
            failures: vec![crate::quarantine::PurgeFailure {
                operation_id: "op-a".to_owned(),
                reason: "payload was deleted but the holding list could not be updated: disk full"
                    .to_owned(),
                partial: true,
                payload_remains: false,
                remaining_bytes: Some(0),
                deleted_bytes: 2048,
            }],
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        let (app, _) = forced_outcome_app(outcome);
        let text = draw(&app, 100, 30);
        assert!(text.contains("REMOVAL DID NOT COMPLETE"), "{text}");
        assert!(text.contains("could not be finalized"), "{text}");
        assert!(
            text.contains("its files were deleted but the holding list could")
                && text.contains("not be updated"),
            "{text}"
        );
        assert!(
            text.contains("2.0 KiB apparent was deleted but is not finalized in the holding list"),
            "{text}"
        );
        assert!(text.contains("Storage reclaimed: 0 B"), "{text}");
        assert!(!text.contains("Permanently removed"), "{text}");
    }

    #[test]
    fn purge_ui_zero_and_unavailable_reclaim_are_explicit() {
        let success = |before, after| crate::quarantine::PurgeOutcome {
            removed: vec!["op-a".to_owned()],
            removed_bytes: 2048,
            free_before: before,
            free_after: after,
            failures: Vec::new(),
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        let (app, _) = forced_outcome_app(success(Some(10_000), Some(10_000)));
        let text = draw(&app, 100, 30);
        assert!(
            text.contains(
                "Permanently removed 1 item(s) · 2.0 KiB apparent size deleted from holding"
            ),
            "{text}"
        );
        assert!(
            text.contains("Storage reclaimed: 0 B (measured free-space change)"),
            "{text}"
        );

        let (app, _) = forced_outcome_app(success(None, None));
        let text = draw(&app, 100, 30);
        assert!(
            text.contains("Storage reclaimed: measurement unavailable"),
            "{text}"
        );
        assert!(!text.contains("Storage reclaimed: 0 B"), "{text}");
    }

    #[test]
    fn holding_lists_recovery_required_records_for_inspection() {
        let service = Arc::new(StatefulHolding::new(&[("op-a", 1024)], &[]));
        {
            let mut ops = service.ops.lock().expect("lock");
            let mut record = ops[0].clone();
            record.operation_id = "op-rec".to_owned();
            record.original_path = std::path::PathBuf::from("/home/dev/op-rec");
            record.state = OperationState::RecoveryRequired;
            record.recovery_from = Some(OperationState::Quarantined);
            record.purge_started = true;
            record.message = Some("partial deletion: permission denied".to_owned());
            ops.push(record);
        }
        let app = stateful_holding_app(service, &[]);
        let text = draw(&app, 100, 30);
        assert!(
            text.contains("need inspection after an interrupted operation"),
            "{text}"
        );
        assert!(text.contains("kept for recovery"), "{text}");
        assert!(
            text.contains("some stored files may already be gone"),
            "{text}"
        );
    }

    #[test]
    fn purge_ui_compact_40x12_keeps_critical_messages_visible() {
        let partial = crate::quarantine::PurgeOutcome {
            removed: Vec::new(),
            removed_bytes: 0,
            free_before: Some(1000),
            free_after: Some(2000),
            failures: vec![crate::quarantine::PurgeFailure {
                operation_id: "op-a".to_owned(),
                reason: "partial deletion: permission denied".to_owned(),
                partial: true,
                payload_remains: true,
                remaining_bytes: Some(4),
                deleted_bytes: 1024,
            }],
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        let (app, _) = forced_outcome_app(partial);
        let text = draw(&app, 40, 12);
        assert!(text.contains("REMOVAL DID NOT COMPLETE"), "{text}");
        assert!(text.contains("1 item(s) not fully removed"), "{text}");
        assert!(text.contains("Reclaimed: 1000 B"), "{text}");

        let zero = crate::quarantine::PurgeOutcome {
            removed: Vec::new(),
            removed_bytes: 0,
            free_before: Some(1000),
            free_after: Some(1000),
            failures: vec![crate::quarantine::PurgeFailure {
                operation_id: "op-a".to_owned(),
                reason: "stored object identity no longer matches the record".to_owned(),
                partial: false,
                payload_remains: true,
                remaining_bytes: None,
                deleted_bytes: 0,
            }],
            reconciled: Vec::new(),
            active_writers: Vec::new(),
            writer_detection_incomplete: false,
        };
        let (app, _) = forced_outcome_app(zero);
        let text = draw(&app, 40, 12);
        assert!(text.contains("NOTHING WAS PERMANENTLY REMOVED"), "{text}");
        assert!(text.contains("1 item(s) refused"), "{text}");
        assert!(text.contains("No disk space reclaimed"), "{text}");

        let service = Arc::new(StatefulHolding::new(&[("op-a", 1024)], &[]));
        {
            let mut ops = service.ops.lock().expect("lock");
            let mut record = ops[0].clone();
            record.operation_id = "op-rec".to_owned();
            record.state = OperationState::RecoveryRequired;
            record.purge_started = true;
            record.message = Some("permanent removal in progress".to_owned());
            ops.push(record);
        }
        let app = stateful_holding_app(service, &[]);
        let text = draw(&app, 40, 12);
        assert!(text.contains("needs inspection; no auto action"), "{text}");
        assert!(text.contains("op-rec"), "{text}");
    }

    #[test]
    fn purge_failure_reason_mapping_is_specific() {
        assert!(
            super::plain_purge_failure(
                "not attempted because the holding list could not be updated after another removal"
            )
            .starts_with("not attempted")
        );
        assert!(
            super::plain_purge_failure(
                "nothing was deleted, but the holding record could not be restored and needs recovery inspection: disk full"
            )
            .contains("holding record needs recovery")
        );
        assert!(
            super::plain_purge_failure("cannot measure the stored item before deletion: x")
                .contains("left untouched")
        );
    }

    #[test]
    fn plain_purge_error_explains_metadata_permission_blocks() {
        let message = "LOCK_ERROR: mutation lock /tmp/q/.lock metadata refused: permissions 0644 allow group/other access";
        let text = super::plain_purge_error(message);
        assert!(text.contains("ownership or permission problem"), "{text}");
        assert!(text.contains("Nothing was changed"), "{text}");
        assert!(text.contains("cleanforge quarantine permissions"), "{text}");
        assert!(
            text.contains("will not change permissions automatically"),
            "{text}"
        );
    }
}
