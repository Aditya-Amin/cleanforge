//! Pixel-art welcome screen.
//!
//! This is a presentation-only entry screen. It reads volume statistics that
//! the dashboard already resolved and renders a bitmap wordmark made of
//! terminal cells; it never scans, discovers or mutates anything.

use std::path::Path;

use ratatui::Frame;
use ratatui::layout::{Alignment, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};

use crate::platform::VolumeInfo;

/// Background used by the whole dashboard.
pub(crate) const BACKGROUND: Color = Color::Rgb(17, 15, 21);
/// Primary violet used by the wordmark and accents.
pub(crate) const VIOLET: Color = Color::Rgb(190, 120, 255);
/// Muted violet-gray for secondary copy.
pub(crate) const MUTED: Color = Color::Rgb(153, 143, 172);
/// Standard text.
pub(crate) const TEXT: Color = Color::Rgb(224, 216, 236);
/// Offset shadow layer.
const SHADOW: Color = Color::Rgb(88, 51, 128);

/// Width the 7x8 pixel wordmark needs, including its shadow.
const FULL_MIN_WIDTH: u16 = 80;
/// Height the full layout wants before the large wordmark is used.
const FULL_MIN_HEIGHT: u16 = 24;
/// Width the 5x7 compact wordmark needs, including its shadow.
const COMPACT_MIN_WIDTH: u16 = 60;

/// One volume's used/total display pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUsage {
    /// Bytes currently used on the volume.
    pub used_bytes: u64,
    /// Total capacity of the volume.
    pub total_bytes: u64,
}

/// Pick the volume that contains `root`, most specific mount first.
#[must_use]
pub fn disk_usage(root: Option<&Path>, volumes: &[VolumeInfo]) -> Option<DiskUsage> {
    let root = root?;
    let volume = volumes
        .iter()
        .filter(|volume| root.starts_with(&volume.root))
        .max_by_key(|volume| volume.root.as_os_str().len())?;
    if volume.total_bytes == 0 {
        return None;
    }
    Some(DiskUsage {
        used_bytes: volume.used_bytes.min(volume.total_bytes),
        total_bytes: volume.total_bytes,
    })
}

/// Compute filled and empty cells for a used/total bar.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // result is bounded by u16 width
pub fn bar_segments(used_bytes: u64, total_bytes: u64, width: u16) -> (u16, u16) {
    if width == 0 {
        return (0, 0);
    }
    if total_bytes == 0 {
        return (0, width);
    }
    let used = used_bytes.min(total_bytes);
    let filled = ((u128::from(used) * u128::from(width) + u128::from(total_bytes) / 2)
        / u128::from(total_bytes)) as u16;
    let filled = if used > 0 && filled == 0 {
        1
    } else if used < total_bytes && filled >= width {
        width.saturating_sub(1)
    } else {
        filled.min(width)
    };
    (filled, width - filled)
}

/// Percentage of capacity used, rounded and clamped.
#[must_use]
pub fn used_percent(used_bytes: u64, total_bytes: u64) -> u8 {
    if total_bytes == 0 {
        return 0;
    }
    let used = used_bytes.min(total_bytes);
    let percent = (u128::from(used) * 100 + u128::from(total_bytes) / 2) / u128::from(total_bytes);
    u8::try_from(percent.min(100)).unwrap_or(100)
}

/// Bar filled and empty glyphs.
#[derive(Debug, Clone, Copy)]
struct BarGlyphs {
    filled: &'static str,
    empty: &'static str,
    ascii: bool,
}

pub(crate) fn ascii_rendering() -> bool {
    bar_glyphs().ascii
}

fn bar_glyphs() -> BarGlyphs {
    let ascii = std::env::var_os("CLEANFORGE_ASCII").is_some()
        || matches!(std::env::var("TERM").as_deref(), Ok("dumb"));
    if ascii {
        BarGlyphs {
            filled: "#",
            empty: "-",
            ascii: true,
        }
    } else {
        BarGlyphs {
            filled: "█",
            empty: "░",
            ascii: false,
        }
    }
}

/// Which wordmark variant fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoKind {
    /// Large 5x7 pixel wordmark.
    Full,
    /// Compact 3x5 pixel wordmark.
    Compact,
    /// Plain text fallback for terminals too small for either bitmap.
    Text,
}

/// Choose a wordmark variant for the available area.
#[must_use]
pub fn logo_kind(width: u16, height: u16) -> LogoKind {
    if width >= FULL_MIN_WIDTH && height >= FULL_MIN_HEIGHT {
        LogoKind::Full
    } else if width >= COMPACT_MIN_WIDTH {
        LogoKind::Compact
    } else {
        LogoKind::Text
    }
}

fn glyph_full(character: char) -> [u8; 8] {
    match character {
        'C' => [
            0b011_1110, 0b110_0011, 0b110_0000, 0b110_0000, 0b110_0000, 0b110_0000, 0b110_0011,
            0b011_1110,
        ],
        'L' => [
            0b110_0000, 0b110_0000, 0b110_0000, 0b110_0000, 0b110_0000, 0b110_0000, 0b111_1111,
            0b111_1111,
        ],
        'E' => [
            0b111_1111, 0b110_0000, 0b110_0000, 0b111_1110, 0b111_1110, 0b110_0000, 0b110_0000,
            0b111_1111,
        ],
        'A' => [
            0b001_1100, 0b011_0110, 0b110_0011, 0b110_0011, 0b111_1111, 0b110_0011, 0b110_0011,
            0b110_0011,
        ],
        'N' => [
            0b110_0011, 0b111_0011, 0b111_1011, 0b110_1111, 0b110_0111, 0b110_0011, 0b110_0011,
            0b110_0011,
        ],
        'F' => [
            0b111_1111, 0b110_0000, 0b110_0000, 0b111_1110, 0b111_1110, 0b110_0000, 0b110_0000,
            0b110_0000,
        ],
        'O' => [
            0b011_1110, 0b110_0011, 0b110_0011, 0b110_0011, 0b110_0011, 0b110_0011, 0b110_0011,
            0b011_1110,
        ],
        'R' => [
            0b111_1110, 0b110_0011, 0b110_0011, 0b111_1110, 0b111_1100, 0b110_1110, 0b110_0111,
            0b110_0011,
        ],
        'G' => [
            0b011_1110, 0b110_0011, 0b110_0000, 0b110_1111, 0b110_1111, 0b110_0011, 0b110_0011,
            0b011_1110,
        ],
        _ => [0; 8],
    }
}

fn glyph_compact(character: char) -> [u8; 7] {
    match character {
        'C' => [
            0b01_110, 0b11_011, 0b11_000, 0b11_000, 0b11_000, 0b11_011, 0b01_110,
        ],
        'L' => [
            0b11_000, 0b11_000, 0b11_000, 0b11_000, 0b11_000, 0b11_000, 0b11_111,
        ],
        'E' => [
            0b11_111, 0b11_000, 0b11_000, 0b11_110, 0b11_110, 0b11_000, 0b11_111,
        ],
        'A' => [
            0b01_110, 0b11_011, 0b11_011, 0b11_111, 0b11_011, 0b11_011, 0b11_011,
        ],
        'N' => [
            0b10_001, 0b11_001, 0b11_101, 0b10_111, 0b10_011, 0b10_001, 0b10_001,
        ],
        'F' => [
            0b11_111, 0b11_000, 0b11_000, 0b11_110, 0b11_110, 0b11_000, 0b11_000,
        ],
        'O' => [
            0b01_110, 0b11_011, 0b11_011, 0b11_011, 0b11_011, 0b11_011, 0b01_110,
        ],
        'R' => [
            0b11_110, 0b11_011, 0b11_011, 0b11_110, 0b11_100, 0b11_010, 0b11_011,
        ],
        'G' => [
            0b01_110, 0b11_011, 0b11_000, 0b11_011, 0b11_011, 0b11_011, 0b01_110,
        ],
        _ => [0; 7],
    }
}

/// Render the pixel wordmark into colored lines.
///
/// `ascii` replaces the block glyph with `#`, so the shape survives a terminal
/// that cannot render block characters.
#[must_use]
pub fn logo_lines(kind: LogoKind, ascii: bool) -> Vec<Line<'static>> {
    let (word, glyph_rows, glyph_width) = match kind {
        LogoKind::Full => ("CLEANFORGE", 8_u8, 7_usize),
        LogoKind::Compact => ("CLEANFORGE", 7_u8, 5_usize),
        LogoKind::Text => {
            return vec![Line::from(Span::styled(
                "CLEANFORGE",
                Style::default().fg(VIOLET).add_modifier(Modifier::BOLD),
            ))];
        }
    };
    let letters: Vec<char> = word.chars().collect();
    let text_width = letters.len() * glyph_width + letters.len().saturating_sub(1);
    let width = text_width + 1;
    let height = usize::from(glyph_rows) + 1;
    let mut grid = vec![vec![0_u8; width]; height];

    // One subtle offset shadow, then the main violet face.
    for layer in 1..=2_u8 {
        let offset = match layer {
            1 => (1, 1),
            _ => (0, 0),
        };
        for (letter_index, character) in letters.iter().enumerate() {
            let rows: [u8; 8] = match kind {
                LogoKind::Full => glyph_full(*character),
                LogoKind::Compact => {
                    let short = glyph_compact(*character);
                    [
                        short[0], short[1], short[2], short[3], short[4], short[5], short[6], 0,
                    ]
                }
                LogoKind::Text => [0; 8],
            };
            let base_x = letter_index * (glyph_width + 1) + offset.0;
            let base_y = offset.1;
            for (row_index, bits) in rows.iter().enumerate().take(usize::from(glyph_rows)) {
                for column in 0..glyph_width {
                    let mask = 1 << (glyph_width - 1 - column);
                    if bits & mask != 0 {
                        let x = base_x + column;
                        let y = base_y + row_index;
                        if let Some(cell) = grid.get_mut(y).and_then(|row| row.get_mut(x)) {
                            *cell = (*cell).max(layer);
                        }
                    }
                }
            }
        }
    }

    let glyph = if ascii { '#' } else { '█' };
    grid.into_iter()
        .map(|row| {
            let last = row.iter().rposition(|cell| *cell != 0);
            let Some(last) = last else {
                return Line::from("");
            };
            let mut spans = Vec::new();
            let mut index = 0_usize;
            while index <= last {
                let value = row[index];
                let mut end = index + 1;
                while end <= last && row[end] == value {
                    end += 1;
                }
                let character = if value == 0 {
                    ' '
                } else if ascii && value == 1 {
                    '.'
                } else {
                    glyph
                };
                let text: String = std::iter::repeat_n(character, end - index).collect();
                let color = match value {
                    1 => SHADOW,
                    2 => VIOLET,
                    _ => BACKGROUND,
                };
                spans.push(Span::styled(text, Style::default().fg(color)));
                index = end;
            }
            Line::from(spans)
        })
        .collect()
}

/// ANSI Shadow wordmark for wide UTF-8 terminals.
///
/// Returns `None` when the terminal is too narrow, ASCII-only, or otherwise
/// should use the pixel fallback.
#[must_use]
pub(crate) fn shadow_logo_lines(width: u16) -> Option<Vec<Line<'static>>> {
    if ascii_rendering() || usize::from(width) < crate::banner::logo_width() + 2 {
        return None;
    }
    let logo_width = crate::banner::logo_width();
    Some(
        crate::banner::LOGO
            .iter()
            .map(|row| {
                let spans: Vec<Span<'static>> = row
                    .chars()
                    .enumerate()
                    .map(|(x, character)| {
                        if character == ' ' {
                            Span::raw(" ")
                        } else {
                            let (r, g, b) = crate::banner::logo_color(x, logo_width, character);
                            Span::styled(
                                character.to_string(),
                                Style::default().fg(Color::Rgb(r, g, b)),
                            )
                        }
                    })
                    .collect();
                Line::from(spans)
            })
            .collect(),
    )
}

fn bar_line(used: u64, total: u64, width: u16) -> Line<'static> {
    let glyphs = bar_glyphs();
    let (filled, empty) = bar_segments(used, total, width);
    let mut text = String::new();
    for _ in 0..filled {
        text.push_str(glyphs.filled);
    }
    for _ in 0..empty {
        text.push_str(glyphs.empty);
    }
    Line::from(Span::styled(
        text,
        Style::default().fg(VIOLET).add_modifier(Modifier::BOLD),
    ))
}

pub(crate) fn disk_lines(usage: Option<DiskUsage>, width: u16) -> Vec<Line<'static>> {
    match usage {
        Some(usage) => {
            let bar_width = width.saturating_sub(2).clamp(8, 40);
            vec![
                Line::from(Span::styled(
                    format!(
                        "Your disk: {} / {}  ({}%)",
                        crate::tui::guided::format_size(usage.used_bytes),
                        crate::tui::guided::format_size(usage.total_bytes),
                        used_percent(usage.used_bytes, usage.total_bytes)
                    ),
                    Style::default().fg(TEXT),
                )),
                bar_line(usage.used_bytes, usage.total_bytes, bar_width),
            ]
        }
        None => vec![Line::from(Span::styled(
            "Disk usage unavailable",
            Style::default().fg(MUTED),
        ))],
    }
}

/// Render the welcome screen.
pub(crate) fn render(
    frame: &mut Frame<'_>,
    root: Option<&Path>,
    volumes: &[VolumeInfo],
    area: Rect,
) {
    frame.render_widget(
        Block::default().style(Style::default().bg(BACKGROUND)),
        area,
    );
    if area.width == 0 || area.height == 0 {
        return;
    }

    let kind = logo_kind(area.width, area.height);
    let usage = disk_usage(root, volumes);
    let mut lines =
        shadow_logo_lines(area.width).unwrap_or_else(|| logo_lines(kind, bar_glyphs().ascii));
    if area.height >= 14 {
        lines.push(Line::from(""));
    }
    if area.height >= 12 {
        lines.push(Line::from(Span::styled(
            "DISK CLEANUP UTILITY",
            Style::default().fg(MUTED),
        )));
    }
    if area.height >= 18 {
        lines.push(Line::from(Span::styled(
            "Free up space. Stay in control.",
            Style::default().fg(TEXT),
        )));
        lines.push(Line::from(""));
    }
    lines.extend(disk_lines(usage, area.width));
    if area.height >= 24 {
        lines.push(Line::from(""));
        lines.extend([
            Line::from(Span::styled(
                "CleanForge finds temporary files and potentially",
                Style::default().fg(MUTED),
            )),
            Line::from(Span::styled(
                "recreatable application caches.",
                Style::default().fg(MUTED),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Nothing changes until you review and approve.",
                Style::default().fg(TEXT),
            )),
            Line::from(Span::styled(
                "Ordinary cleanup uses quarantine instead of permanent deletion.",
                Style::default().fg(MUTED),
            )),
        ]);
    }
    if area.height >= 16 {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "Press ENTER to begin",
        Style::default().fg(VIOLET).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        "? help          q quit",
        Style::default().fg(MUTED),
    )));

    let height = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let top = area.height.saturating_sub(height) / 2;
    let visible = height.min(area.height.saturating_sub(top));
    let rect = Rect {
        x: area.x,
        y: area.y + top,
        width: area.width,
        height: visible,
    };
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), rect);
}

#[cfg(test)]
mod tests {
    use super::{
        DiskUsage, LogoKind, bar_segments, disk_usage, logo_kind, logo_lines, used_percent,
    };
    use crate::platform::VolumeInfo;
    use std::path::{Path, PathBuf};

    fn volume(root: &str, used: u64, total: u64) -> VolumeInfo {
        VolumeInfo {
            root: PathBuf::from(root),
            name: None,
            fs_type: None,
            total_bytes: total,
            free_bytes: total.saturating_sub(used),
            available_bytes: total.saturating_sub(used),
            used_bytes: used,
            read_only: false,
            removable: None,
        }
    }

    #[test]
    fn disk_usage_uses_the_volume_containing_the_root() {
        let volumes = [
            volume("/", 100, 400),
            volume("/home", 50, 200),
            volume("/home/dev/cache", 10, 40),
        ];
        let usage =
            disk_usage(Some(Path::new("/home/dev/project")), &volumes).expect("matching volume");
        assert_eq!(
            usage,
            DiskUsage {
                used_bytes: 50,
                total_bytes: 200
            }
        );
    }

    #[test]
    fn disk_usage_is_unavailable_for_zero_or_missing_volumes() {
        assert_eq!(disk_usage(None, &[volume("/", 1, 2)]), None);
        assert!(disk_usage(Some(Path::new("/home/dev")), &[volume("/", 1, 2)]).is_some());
        assert_eq!(
            disk_usage(Some(Path::new("/other")), &[volume("/home", 1, 2)]),
            None
        );
        assert_eq!(disk_usage(Some(Path::new("/")), &[volume("/", 0, 0)]), None);
    }

    #[test]
    fn progress_bar_rounds_and_preserves_nonempty_ends() {
        assert_eq!(bar_segments(126, 196, 20), (13, 7));
        assert_eq!(used_percent(126, 196), 64);
        assert_eq!(bar_segments(0, 196, 20), (0, 20));
        assert_eq!(bar_segments(196, 196, 20), (20, 0));
        assert_eq!(bar_segments(1, 1_000_000, 20), (1, 19));
        assert_eq!(bar_segments(999_999, 1_000_000, 20), (19, 1));
        assert_eq!(bar_segments(1, 0, 20), (0, 20));
        assert_eq!(bar_segments(1, 2, 0), (0, 0));
    }

    #[test]
    fn shadow_logo_is_available_only_when_wide() {
        assert!(super::shadow_logo_lines(100).is_some());
        assert!(super::shadow_logo_lines(86).is_some());
        assert!(super::shadow_logo_lines(85).is_none());
        assert!(super::shadow_logo_lines(80).is_none());
        assert!(super::shadow_logo_lines(40).is_none());
        let lines = super::shadow_logo_lines(100).expect("wide logo");
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn logo_has_a_large_and_a_compact_pixel_form_and_ascii_fallback() {
        assert_eq!(logo_kind(100, 30), LogoKind::Full);
        assert_eq!(logo_kind(80, 24), LogoKind::Full);
        assert_eq!(logo_kind(79, 24), LogoKind::Compact);
        assert_eq!(logo_kind(70, 20), LogoKind::Compact);
        assert_eq!(logo_kind(59, 20), LogoKind::Text);
        assert_eq!(logo_kind(40, 12), LogoKind::Text);
        assert_eq!(logo_kind(100, 20), LogoKind::Compact);

        let full = logo_lines(LogoKind::Full, false);
        assert!(full.len() >= 8);
        assert!(full.iter().any(|line| line.to_string().contains('█')));
        let ascii = logo_lines(LogoKind::Full, true);
        assert!(ascii.iter().any(|line| line.to_string().contains('#')));
        assert!(ascii.iter().any(|line| line.to_string().contains('.')));
        assert!(!ascii.iter().any(|line| line.to_string().contains('█')));
        let text = logo_lines(LogoKind::Text, false);
        assert_eq!(text.len(), 1);
        assert!(text[0].to_string().contains("CLEANFORGE"));
    }
}
