//! Rendering for the AI setup wizard, AI settings and the agent run.
//!
//! Presentation only: everything comes from [`App`] state. Raw tool
//! arguments, evidence and the model's unparsed final text appear only
//! behind the details expansion, and the runner has already redacted
//! secrets from all of it before it reached these states.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::agent::config::{MODEL_CHOICES, SetupState};
use crate::agent::events::AgentEvent;

use super::agent::{KEYS_URL, SetupScreen};
use super::app::App;
use super::ui::theme;

fn styled(text: impl Into<String>, color: ratatui::style::Color) -> Span<'static> {
    Span::styled(text.into(), Style::default().fg(color))
}

fn styled_line(text: impl Into<String>, color: ratatui::style::Color) -> Line<'static> {
    Line::from(styled(text.into(), color))
}

fn title(text: &str) -> Line<'static> {
    Line::from(Span::styled(
        text.to_owned(),
        Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    ))
}

/// Split an area into a body and the two-line action footer.
fn split(area: Rect) -> (Rect, Rect) {
    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(2)]).split(area);
    (chunks[0], chunks[1])
}

fn body(frame: &mut Frame<'_>, lines: Vec<Line<'static>>, area: Rect) {
    frame.render_widget(
        ratatui::widgets::Paragraph::new(lines).wrap(ratatui::widgets::Wrap { trim: false }),
        area,
    );
}

fn footer(frame: &mut Frame<'_>, area: Rect, action: &str, hint: &str) {
    let lines = vec![
        Line::from(Span::styled(
            action.to_owned(),
            Style::default()
                .fg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            hint.to_owned(),
            Style::default().fg(theme::MUTED),
        )),
    ];
    frame.render_widget(ratatui::widgets::Paragraph::new(lines), area);
}

fn radio_lines(
    cursor: usize,
    current: Option<&str>,
    probes: &[crate::agent::provider::ModelProbe],
    checking: bool,
) -> Vec<Line<'static>> {
    use crate::agent::provider::ModelAvailability;
    let mut lines = Vec::new();
    for (index, choice) in MODEL_CHOICES.iter().enumerate() {
        let marker = if index == cursor { "(•)" } else { "( )" };
        let current_tag = if current == Some(choice.id) {
            "  (current)"
        } else {
            ""
        };
        // Per-model availability is independent of the shared credential:
        // one key can authenticate while a single model is unavailable.
        let (state_text, state_color) = match probes
            .iter()
            .find(|probe| probe.id == choice.id)
            .map(|probe| probe.state)
        {
            Some(ModelAvailability::Available) => ("  Available", theme::GREEN),
            Some(ModelAvailability::Unavailable) => ("  Unavailable", theme::RED),
            Some(ModelAvailability::Unverified) => ("  Could not verify", theme::AMBER),
            None if checking => ("  Checking…", theme::AMBER),
            None => ("", theme::DIM),
        };
        lines.push(Line::from(vec![
            Span::raw("  "),
            styled(
                format!("{marker} {}", choice.label),
                if index == cursor {
                    theme::TEXT
                } else {
                    theme::MUTED
                },
            ),
            styled(current_tag.to_owned(), theme::DIM),
            styled(state_text.to_owned(), state_color),
        ]));
        lines.push(Line::from(styled(
            format!("      {}", choice.description),
            theme::DIM,
        )));
    }
    lines
}

/// Render the first-run setup wizard.
#[allow(clippy::too_many_lines)] // one screen builder per wizard screen
pub fn render_setup(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let Some(wizard) = app.ai_setup() else {
        return;
    };
    let (body_area, foot_area) = split(area);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let (action, hint): (&str, String) = match wizard.screen() {
        SetupScreen::Intro => {
            lines.push(title("Connect AI"));
            lines.push(Line::from(""));
            lines.push(Line::from(
                "CleanForge can ask an AI model to investigate what is using space",
            ));
            lines.push(Line::from(
                "on this computer. The AI only looks — it cannot delete, move or",
            ));
            lines.push(Line::from("change anything, ever."));
            lines.push(Line::from(""));
            lines.push(Line::from(styled(
                "You will need a free OpenRouter API key. Nothing runs until you",
                theme::MUTED,
            )));
            lines.push(Line::from(styled(
                "choose Check My Computer.",
                theme::MUTED,
            )));
            ("[ ENTER ] Connect OpenRouter", "s skip for now".to_owned())
        }
        SetupScreen::Key => {
            lines.push(title("Your OpenRouter API key"));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Create a free key at {KEYS_URL} and paste it below."
            )));
            lines.push(Line::from(styled(
                "The key is stored in your system credential store, never in a file.",
                theme::MUTED,
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(format!("Key: {}_", wizard.key_display())));
            lines.push(Line::from(""));
            if wizard.tester().is_testing() {
                lines.push(styled_line("Connecting…", theme::AMBER));
            } else if let Some(error) = wizard.error() {
                let color = if wizard.is_validated() {
                    theme::GREEN
                } else {
                    theme::AMBER
                };
                lines.push(styled_line(error.to_owned(), color));
            }
            if wizard.is_validated() {
                lines.push(styled_line("Press ENTER to continue.", theme::GREEN));
            }
            (
                "[ ENTER ] Test connection",
                "tab show/hide · esc back".to_owned(),
            )
        }
        SetupScreen::Model => {
            lines.push(title("Choose a model"));
            lines.push(Line::from(""));
            lines.extend(radio_lines(
                wizard.model_cursor(),
                None,
                wizard.model_probes(),
                wizard.tester().is_testing(),
            ));
            lines.push(Line::from(""));
            lines.push(styled_line(
                "You can change this later in AI settings.",
                theme::MUTED,
            ));
            ("[ ENTER ] Continue", "j/k choose · esc back".to_owned())
        }
        SetupScreen::Review => {
            lines.push(title("Review"));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Model: {}",
                wizard.selected_model().label
            )));
            if wizard.is_validated() {
                lines.push(styled_line("Key: tested and working", theme::GREEN));
            } else {
                lines.push(styled_line("Key: not tested yet", theme::AMBER));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(styled(
                "Save & Continue stores the key and returns to the dashboard.",
                theme::MUTED,
            )));
            lines.push(Line::from(styled(
                "Nothing is investigated until you choose Check My Computer.",
                theme::MUTED,
            )));
            if let Some(error) = wizard.error()
                && !wizard.is_validated()
            {
                lines.push(Line::from(""));
                lines.push(styled_line(error.to_owned(), theme::AMBER));
            }
            ("[ ENTER ] Save & Continue", "esc back".to_owned())
        }
        SetupScreen::Ready => {
            lines.push(title("You're connected"));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Model: {}",
                wizard.selected_model().label
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(
                "The AI is ready whenever you choose Check My Computer.",
            ));
            lines.push(Line::from("Nothing ran automatically."));
            ("[ ENTER ] Continue to dashboard", String::new())
        }
    };
    body(frame, lines, body_area);
    footer(frame, foot_area, action, &hint);
}

/// Render the AI settings screen.
pub fn render_ai_settings(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (body_area, foot_area) = split(area);
    let ai = app.ai();
    let screen = app.ai_settings_screen();
    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(title("AI settings"));
    lines.push(Line::from(""));
    if app.ai_connected() {
        lines.push(Line::from(vec![
            styled("Status: ", theme::MUTED),
            styled("Connected", theme::GREEN),
            styled(format!(" — {}", ai.model_label()), theme::TEXT),
        ]));
    } else if ai.setup == SetupState::Connected {
        lines.push(Line::from(vec![
            styled("Status: ", theme::MUTED),
            styled("Set up, but no key is stored", theme::AMBER),
        ]));
    } else {
        lines.push(Line::from(vec![
            styled("Status: ", theme::MUTED),
            styled("Not connected", theme::AMBER),
        ]));
    }
    if screen.is_testing() {
        lines.push(styled_line("Connecting…", theme::AMBER));
    } else if let Some(message) = screen.message() {
        let color = if message.contains("successful") || message.contains("saved") {
            theme::GREEN
        } else {
            theme::AMBER
        };
        lines.push(styled_line(message.to_owned(), color));
    }

    lines.push(Line::from(vec![
        styled("API key: ", theme::MUTED),
        if app.credential_saved() {
            styled("Saved", theme::GREEN)
        } else {
            styled("Not saved", theme::AMBER)
        },
    ]));
    lines.push(Line::from(""));
    lines.push(styled_line("Model", theme::MUTED));
    lines.extend(radio_lines(
        screen.model_cursor(),
        Some(&ai.selected_model),
        screen.model_probes(),
        screen.is_testing(),
    ));
    lines.push(Line::from(""));

    if screen.replacing() {
        lines.push(Line::from(""));
        lines.push(styled_line("Replace your key", theme::TEXT));
        lines.push(Line::from(format!("New key: {}_", screen.key_display())));
        lines.push(styled_line(
            "The current key keeps working until the new one passes its test.",
            theme::MUTED,
        ));
    }
    if screen.confirm_disconnect() {
        lines.push(Line::from(""));
        lines.push(styled_line(
            "Remove the stored key? Your model choice and history are kept.",
            theme::AMBER,
        ));
    }
    lines.push(Line::from(""));
    lines.push(styled_line(
        "Disconnecting removes the key only. Cleanup and quarantine history stay.",
        theme::DIM,
    ));

    let (action, hint) = if screen.replacing() {
        (
            "[ ENTER ] Test & save new key",
            "tab show/hide · esc cancel",
        )
    } else if screen.confirm_disconnect() {
        ("[ Y ] Yes, disconnect", "n keep my key")
    } else {
        (
            "[ ENTER ] Use this model",
            "t test connection · r replace key · x disconnect · esc back",
        )
    };
    body(frame, lines, body_area);
    footer(frame, foot_area, action, hint);
}

/// Render the agent progress / result screen.
///
/// The finished screen is rendered from the validated [`UiSpec`] through
/// the component registry; the running screen is the spec's
/// `ProgressPanel`. Scrolling is bounded: the offset is clamped to the
/// rendered height, and `j`/`k` move it (see the app key dispatch).
#[allow(clippy::too_many_lines)] // running, single-column and two-column layouts in one screen
pub fn render_agent(frame: &mut Frame<'_>, app: &App, area: Rect) {
    // The investigation result is the one guided screen that may use the
    // full terminal width: wide terminals get roomier cards (and a
    // two-column layout), narrow ones stack. Narrative lines still cap
    // at a readable width via `effective_width`.
    let margin = if area.width >= 60 { 2 } else { 1 }.min(area.width);
    let inner = Rect {
        x: area.x + margin,
        y: area.y,
        width: area.width.saturating_sub(margin * 2).max(1),
        height: area.height,
    };
    let (body_area, foot_area) = split(inner);
    let run = app.agent_run();
    let width = effective_width(body_area.width);

    if run.is_running() {
        render_processing(frame, run, body_area, foot_area);
        return;
    }

    if run.ui_spec().is_some() {
        let expanded = run.show_details();
        let cached = run.result_lines(width, expanded);
        let offset_for = |len: usize, height: u16| {
            let max_offset = len.saturating_sub(usize::from(height));
            u16::try_from(run.scroll().min(max_offset)).unwrap_or(u16::MAX)
        };
        match &*cached {
            super::agent::CachedLines::Single(lines) => {
                let offset = offset_for(lines.len(), body_area.height);
                frame.render_widget(
                    ratatui::widgets::Paragraph::new(lines.as_slice())
                        .wrap(ratatui::widgets::Wrap { trim: false })
                        .scroll((offset, 0)),
                    body_area,
                );
            }
            super::agent::CachedLines::Two {
                header,
                left,
                right,
            } => {
                let header_height = u16::try_from(header.len())
                    .unwrap_or(u16::MAX)
                    .min(body_area.height);
                let chunks =
                    Layout::vertical([Constraint::Length(header_height), Constraint::Min(0)])
                        .split(body_area);
                frame.render_widget(
                    ratatui::widgets::Paragraph::new(header.as_slice())
                        .wrap(ratatui::widgets::Wrap { trim: false }),
                    chunks[0],
                );
                let (left_w, gap, _right_w) = super::agent::two_column_widths(width);
                let columns = Layout::horizontal([
                    Constraint::Length(left_w),
                    Constraint::Length(gap),
                    Constraint::Min(0),
                ])
                .split(chunks[1]);
                let height = columns[0].height;
                let offset = offset_for(left.len().max(right.len()), height);
                frame.render_widget(
                    ratatui::widgets::Paragraph::new(left.as_slice())
                        .wrap(ratatui::widgets::Wrap { trim: false })
                        .scroll((offset, 0)),
                    columns[0],
                );
                frame.render_widget(
                    ratatui::widgets::Paragraph::new(right.as_slice())
                        .wrap(ratatui::widgets::Wrap { trim: false })
                        .scroll((offset, 0)),
                    columns[2],
                );
            }
        }
        drop(cached);
        let mut hint = if app.agent_review_ready() {
            "j/k scroll · r review safe cleanup items · d technical details"
        } else {
            "j/k scroll · d technical details"
        }
        .to_owned();
        if app.opencode_maintenance_available() {
            hint.push_str(" · o OpenCode");
        }
        hint.push_str(" · q quit");
        let hint = hint.as_str();
        let action = if app.agent_review_ready() {
            "[ ENTER ] Review & clean"
        } else {
            "[ ENTER ] Back to overview"
        };
        footer(frame, foot_area, action, hint);
        return;
    }

    let lines: Vec<Line<'static>> = vec![
        title("Check My Computer"),
        Line::from(""),
        Line::from("No AI check has run yet. Scan your disk first, then press i."),
    ];
    body(frame, lines, body_area);
    footer(
        frame,
        foot_area,
        "[ ENTER ] Back to overview",
        "i check with AI",
    );
}

/// Readable content width for the result screen at a given body width:
/// full width when narrow, capped narrative width when medium, full
/// width (two-column) when wide.
fn effective_width(body_width: u16) -> u16 {
    // Use the available width at every size; the layout code already
    // stacks columns below the wide threshold.
    body_width
}

/// Friendly processing heading derived from the runner's actual
/// progress/action state (never invented activity).
fn activity_heading(progress: &str, last_action: &str) -> String {
    if progress.contains("format") {
        return "Preparing findings".to_owned();
    }
    if progress.contains("retrying") {
        return "Still working — OpenRouter is busy".to_owned();
    }
    let action_label = last_action.split(" (").next().unwrap_or_default();
    if !action_label.trim().is_empty() {
        return action_label.to_owned();
    }
    let _ = progress;
    "Analyzing storage".to_owned()
}

/// Labels of completed tool checks, in execution order, consecutive
/// duplicates collapsed. Failed checks are not "completed".
fn completed_activities(events: &[AgentEvent]) -> Vec<String> {
    let mut open: Vec<String> = Vec::new();
    let mut done: Vec<String> = Vec::new();
    for event in events {
        match event {
            AgentEvent::ToolExecutionStarted { action, .. } => {
                open.push(activity_label(action));
            }
            AgentEvent::ToolExecutionCompleted { .. } => {
                if let Some(label) = open.pop()
                    && done.last().is_none_or(|last| last != &label)
                {
                    done.push(label);
                }
            }
            AgentEvent::ToolExecutionFailed { .. } => {
                open.pop();
            }
            _ => {}
        }
    }
    done
}

fn activity_label(action: &str) -> String {
    action
        .split(" (")
        .next()
        .unwrap_or(action)
        .trim()
        .to_owned()
}

/// The animated processing screen (running state only).
///
/// Driven entirely by existing run state: the spinner frame derives
/// from elapsed time (the event loop redraws while busy), the heading
/// and history come from real runner events, and metrics reset on
/// every `attach`. Leaving the running state removes this screen —
/// the animation cannot outlive the run.
#[allow(clippy::too_many_lines)] // one screen: header, history, metrics, details
fn render_processing(
    frame: &mut Frame<'_>,
    run: &super::agent::AgentRunState,
    body_area: Rect,
    foot_area: Rect,
) {
    use super::components::{ActivitySpinner, format_cost, spinner_frame};
    let heading_text = activity_heading(run.progress(), run.last_action());
    let subline = if !run.last_action().is_empty() && run.last_action() != run.progress() {
        run.last_action().to_owned()
    } else if !run.progress().is_empty() && run.progress() != heading_text {
        run.progress().to_owned()
    } else {
        String::new()
    };

    // Compact inline header: a one-cell Braille spinner directly left
    // of the current activity heading (Claude Code-style), with the
    // muted current-action subline beneath it when present.
    let mut heading_lines = vec![Line::from(Span::styled(
        heading_text.clone(),
        Style::default()
            .fg(theme::TEXT)
            .add_modifier(Modifier::BOLD),
    ))];
    if !subline.is_empty() {
        heading_lines.push(styled_line(subline, theme::MUTED));
    }
    if run.is_cancelling() {
        heading_lines.push(styled_line("Cancelling…", theme::AMBER));
    }
    let header_height = u16::try_from(heading_lines.len()).unwrap_or(1).max(1);
    let sections = Layout::vertical([
        Constraint::Length(header_height),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .split(body_area);
    let title_chunks =
        Layout::horizontal([Constraint::Length(2), Constraint::Min(0)]).split(sections[0]);
    frame.render_widget(
        ActivitySpinner {
            frame: spinner_frame(run.elapsed()),
        },
        title_chunks[0],
    );
    frame.render_widget(
        ratatui::widgets::Paragraph::new(heading_lines)
            .wrap(ratatui::widgets::Wrap { trim: false }),
        title_chunks[1],
    );

    let rest = sections[2];
    let completed = completed_activities(run.events());
    let history_lines: Vec<Line<'static>> = if run.show_details() {
        let mut lines = vec![styled_line("Details so far", theme::TEXT)];
        for event in run.events() {
            if let AgentEvent::ToolCallParsed {
                name, arguments, ..
            } = event
            {
                lines.push(styled_line(
                    format!("check {name}: {arguments}"),
                    theme::MUTED,
                ));
            }
        }
        lines
    } else {
        let mut lines: Vec<Line<'static>> = vec![styled_line("Completed checks", theme::MUTED)];
        lines.extend(
            completed
                .iter()
                .rev()
                .take(4)
                .rev()
                .map(|label| styled_line(format!("✓ {label}"), theme::MUTED)),
        );
        if completed.is_empty() {
            lines.push(styled_line("No checks completed yet", theme::DIM));
        }
        lines
    };

    let mut metric_lines: Vec<Line<'static>> = vec![
        styled_line(format!("Model: {}", run.model_label()), theme::TEXT),
        styled_line(
            format!(
                "Step {} · {}",
                run.current_step(),
                super::components::format_elapsed(run.elapsed())
            ),
            theme::TEXT,
        ),
        styled_line(
            format!(
                "{} input · {} output",
                super::guided::format_tokens(run.tokens().prompt_tokens),
                super::guided::format_tokens(run.tokens().completion_tokens)
            ),
            theme::MUTED,
        ),
    ];
    if let Some(cost) = run.cost() {
        metric_lines.push(styled_line(
            format!("Cost: {}", format_cost(Some(cost))),
            theme::MUTED,
        ));
    }
    // The metrics panel is sized to its content (lines + borders), never
    // stretched to fill the terminal height.
    let metrics_height = u16::try_from(metric_lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(2)
        .min(rest.height);

    let wide = rest.width >= 76;
    if wide {
        let columns = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(rest);
        frame.render_widget(
            ratatui::widgets::Paragraph::new(history_lines)
                .wrap(ratatui::widgets::Wrap { trim: false }),
            columns[0],
        );
        let panel_chunks =
            Layout::vertical([Constraint::Length(metrics_height), Constraint::Min(0)])
                .split(columns[1]);
        frame.render_widget(
            ratatui::widgets::Paragraph::new(metric_lines)
                .block(super::ui::block("Investigation"))
                .wrap(ratatui::widgets::Wrap { trim: false }),
            panel_chunks[0],
        );
    } else {
        let history_height = u16::try_from(history_lines.len())
            .unwrap_or(u16::MAX)
            .min(6);
        let chunks = Layout::vertical([
            Constraint::Length(history_height),
            Constraint::Length(metrics_height),
            Constraint::Min(0),
        ])
        .split(rest);
        frame.render_widget(
            ratatui::widgets::Paragraph::new(history_lines)
                .wrap(ratatui::widgets::Wrap { trim: false }),
            chunks[0],
        );
        frame.render_widget(
            ratatui::widgets::Paragraph::new(metric_lines)
                .block(super::ui::block("Investigation"))
                .wrap(ratatui::widgets::Wrap { trim: false }),
            chunks[1],
        );
    }
    footer(
        frame,
        foot_area,
        "[ C ] Cancel the check",
        if foot_area.width >= 60 {
            "esc cancel · d technical details · the AI only looks — it cannot change anything"
        } else {
            "esc cancel · d details"
        },
    );
}

#[cfg(test)]
mod tests {
    use super::{activity_heading, completed_activities};
    use crate::agent::RunId;
    use crate::agent::events::AgentEvent;

    fn started(run: RunId, action: &str) -> AgentEvent {
        AgentEvent::ToolExecutionStarted {
            run,
            step: 1,
            index: 0,
            id: "c1".to_owned(),
            name: "fs_stat".to_owned(),
            action: action.to_owned(),
        }
    }

    fn completed(run: RunId) -> AgentEvent {
        AgentEvent::ToolExecutionCompleted {
            run,
            step: 1,
            index: 0,
            id: "c1".to_owned(),
            name: "fs_stat".to_owned(),
            bytes: 10,
            duration_ms: 1,
        }
    }

    #[test]
    fn headings_come_from_real_progress_state() {
        assert_eq!(
            activity_heading("Asking the AI to investigate", ""),
            "Analyzing storage"
        );
        assert_eq!(activity_heading("", ""), "Analyzing storage");
        assert_eq!(
            activity_heading("Asking the AI to format its findings", ""),
            "Preparing findings"
        );
        assert!(activity_heading("OpenRouter is busy — retrying", "").contains("busy"));
        assert_eq!(
            activity_heading(
                "Continuing the investigation",
                "Checking a file (/home/u/.cache)"
            ),
            "Checking a file"
        );
    }

    #[test]
    fn completed_activities_track_real_tool_outcomes() {
        let run = RunId::next();
        let events = vec![
            started(run, "Checking a file (/home/u/.cache)"),
            completed(run),
            started(run, "Checking a file (/home/u/.cache)"),
            completed(run),
            started(run, "Looking inside a folder"),
            AgentEvent::ToolExecutionFailed {
                run,
                step: 1,
                index: 0,
                id: "c2".to_owned(),
                name: "fs_stat".to_owned(),
                reason: "missing".to_owned(),
            },
        ];
        assert_eq!(completed_activities(&events), vec!["Checking a file"]);
    }
}
