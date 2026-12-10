//! Small, bounded bar geometry shared by guided screens.

use ratatui::style::Color;

/// One segment of a proportional bar.
#[derive(Debug, Clone, Copy)]
pub struct Segment {
    /// Bytes represented by this segment.
    pub bytes: u64,
    /// Glyph used for filled cells.
    pub glyph: char,
    /// Optional color for filled cells.
    pub color: Option<Color>,
}

/// One rendered cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    /// Character to draw.
    pub glyph: char,
    /// Optional foreground color.
    pub color: Option<Color>,
}

/// Lay out segments proportionally, giving every non-zero segment at least one
/// cell and filling the remainder with `empty`.
///
/// Returns the cells and whether any non-zero segment was too small for its
/// exact share.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn layout(width: u16, total: u64, segments: &[Segment], empty: char) -> (Vec<Cell>, bool) {
    let width = usize::from(width);
    let mut cells = Vec::with_capacity(width);
    if width == 0 {
        return (cells, false);
    }
    if total == 0 {
        cells.resize(
            width,
            Cell {
                glyph: empty,
                color: None,
            },
        );
        return (cells, false);
    }
    let mut counts = Vec::with_capacity(segments.len());
    let mut tiny = false;
    let mut assigned = 0_usize;
    for segment in segments {
        let exact =
            (u128::from(segment.bytes) * width as u128 + u128::from(total) / 2) / u128::from(total);
        let mut count = exact as usize;
        if segment.bytes > 0 && count == 0 {
            count = 1;
            tiny = true;
        }
        count = count.min(width);
        counts.push(count);
        assigned = assigned.saturating_add(count);
    }
    // Reduce from the end if rounding over-allocated.
    while assigned > width {
        let mut reduced = false;
        for count in counts.iter_mut().rev() {
            if *count > 1 {
                *count -= 1;
                assigned -= 1;
                reduced = true;
                break;
            }
        }
        if !reduced {
            break;
        }
    }
    for (segment, count) in segments.iter().zip(counts) {
        for _ in 0..count {
            cells.push(Cell {
                glyph: segment.glyph,
                color: segment.color,
            });
        }
    }
    while cells.len() < width {
        cells.push(Cell {
            glyph: empty,
            color: None,
        });
    }
    cells.truncate(width);
    (cells, tiny)
}

/// Number of filled cells for a value in a fixed-width bar.
#[must_use]
pub fn filled(width: u16, value: u64, total: u64) -> u16 {
    if width == 0 || total == 0 {
        return 0;
    }
    let cells = (u128::from(value.min(total)) * u128::from(width) + u128::from(total) / 2)
        / u128::from(total);
    u16::try_from(cells.min(u128::from(width))).unwrap_or(width)
}

#[cfg(test)]
mod tests {
    use super::{Segment, filled, layout};
    use ratatui::style::Color;

    #[test]
    fn proportional_segments_fill_the_width() {
        let segments = [
            Segment {
                bytes: 50,
                glyph: '#',
                color: Some(Color::Green),
            },
            Segment {
                bytes: 50,
                glyph: '=',
                color: Some(Color::Yellow),
            },
        ];
        let (cells, tiny) = layout(10, 100, &segments, ' ');
        assert_eq!(cells.len(), 10);
        assert_eq!(cells.iter().filter(|cell| cell.glyph == '#').count(), 5);
        assert_eq!(cells.iter().filter(|cell| cell.glyph == '=').count(), 5);
        assert!(!tiny);
    }

    #[test]
    fn tiny_nonzero_segment_gets_one_cell_and_is_flagged() {
        let segments = [Segment {
            bytes: 1,
            glyph: '#',
            color: None,
        }];
        let (cells, tiny) = layout(20, 1_000_000_000, &segments, ' ');
        assert_eq!(cells[0].glyph, '#');
        assert!(tiny);
        assert_eq!(cells.len(), 20);
    }

    #[test]
    fn zero_total_is_empty() {
        let (cells, tiny) = layout(8, 0, &[], ' ');
        assert_eq!(cells.len(), 8);
        assert!(!tiny);
        assert!(cells.iter().all(|cell| cell.glyph == ' '));
    }

    #[test]
    fn filled_cells_round_and_clamp() {
        assert_eq!(filled(20, 126, 196), 13);
        assert_eq!(filled(20, 0, 196), 0);
        assert_eq!(filled(20, 196, 196), 20);
        assert_eq!(filled(20, 1, 0), 0);
    }
}
