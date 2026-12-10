//! Startup banner (ANSI Shadow). Only std, plus `crossterm::terminal::size`,
//! which is already in the tree as Ratatui's backend.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};

/// One &str per row so leading/trailing spaces survive editors and rustfmt.
pub(crate) const LOGO: [&str; 6] = [
    " ██████╗██╗     ███████╗ █████╗ ███╗   ██╗███████╗ ██████╗ ██████╗  ██████╗ ███████╗",
    "██╔════╝██║     ██╔════╝██╔══██╗████╗  ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝",
    "██║     ██║     █████╗  ███████║██╔██╗ ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗  ",
    "██║     ██║     ██╔══╝  ██╔══██║██║╚██╗██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝  ",
    "╚██████╗███████╗███████╗██║  ██║██║ ╚████║██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗",
    " ╚═════╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝",
];

const LEFT: (u8, u8, u8) = (0, 229, 255); // cyan
const RIGHT: (u8, u8, u8) = (57, 255, 20); // neon green

/// Color capability of the output stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ColorLevel {
    /// No ANSI escapes.
    Off,
    /// Basic 16-color terminal.
    Ansi16,
    /// 24-bit color terminal.
    TrueColor,
}

/// Detect color support from environment and TTY state.
#[must_use]
pub fn detect_color(stdout_is_tty: bool) -> ColorLevel {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
    let dumb = std::env::var("TERM").is_ok_and(|term| term == "dumb");
    if !stdout_is_tty || no_color || dumb {
        return ColorLevel::Off;
    }
    match std::env::var("COLORTERM").as_deref() {
        Ok("truecolor" | "24bit") => ColorLevel::TrueColor,
        _ => ColorLevel::Ansi16,
    }
}

/// Width of the widest logo row in characters.
#[must_use]
pub(crate) fn logo_width() -> usize {
    LOGO.iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
}

fn lerp(a: u8, b: u8, t: f32) -> f32 {
    f32::from(a) + (f32::from(b) - f32::from(a)) * t
}

/// Color for one logo glyph at column `x`, with shadow glyphs dimmed.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // bounded 8-bit gradient
pub(crate) fn logo_color(x: usize, width: usize, character: char) -> (u8, u8, u8) {
    let span = width.saturating_sub(1).max(1) as f32;
    let t = x as f32 / span;
    let shade = if character == '█' { 1.0 } else { 0.45 };
    (
        (lerp(LEFT.0, RIGHT.0, t) * shade).round() as u8,
        (lerp(LEFT.1, RIGHT.1, t) * shade).round() as u8,
        (lerp(LEFT.2, RIGHT.2, t) * shade).round() as u8,
    )
}

fn render_logo(level: ColorLevel) -> String {
    let width = logo_width();
    let mut out = String::with_capacity(LOGO.len() * width * 12);
    for row in LOGO {
        for (x, character) in row.chars().enumerate() {
            if character == ' ' {
                out.push(' ');
                continue;
            }
            match level {
                ColorLevel::Off => out.push(character),
                ColorLevel::Ansi16 => {
                    let _ = write!(
                        out,
                        "\x1b[{}m{character}",
                        if character == '█' { "92" } else { "32" }
                    );
                }
                ColorLevel::TrueColor => {
                    let (r, g, b) = logo_color(x, width, character);
                    let _ = write!(out, "\x1b[38;2;{r};{g};{b}m{character}");
                }
            }
        }
        if level != ColorLevel::Off {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
    }
    out
}

fn paint(level: ColorLevel, sgr: &str, text: &str) -> String {
    if level == ColorLevel::Off {
        text.to_owned()
    } else {
        format!("\x1b[{sgr}m{text}\x1b[0m")
    }
}

/// Print the startup banner.
///
/// # Errors
///
/// Returns an I/O error when writing to `out` fails.
pub fn print_banner(
    out: &mut impl Write,
    level: ColorLevel,
    term_width: usize,
    version: &str,
) -> io::Result<()> {
    if term_width >= logo_width() + 2 {
        out.write_all(render_logo(level).as_bytes())?;
    } else {
        writeln!(out, "{}", paint(level, "1;92", "CLEANFORGE"))?;
    }
    let tagline = "Safe disk cleanup - nothing changes until you approve.";
    writeln!(
        out,
        "{}  {}",
        paint(level, "2", tagline),
        paint(level, "2", &format!("v{version}"))
    )?;
    writeln!(out)
}

fn locale_is_utf8() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|key| std::env::var(key).ok().filter(|value| !value.is_empty()))
        .is_some_and(|value| value.to_lowercase().contains("utf"))
}

/// Call before the TUI starts (never inside the alternate screen).
/// Silent when piped or in `--json` mode.
pub fn show_if_interactive() {
    let stdout = io::stdout();
    if !stdout.is_terminal() {
        return;
    }
    let width = if locale_is_utf8() {
        crossterm::terminal::size().map_or(80, |(width, _)| usize::from(width))
    } else {
        0
    };
    let _ = print_banner(
        &mut stdout.lock(),
        detect_color(true),
        width,
        crate::VERSION,
    );
}

#[cfg(test)]
mod tests {
    use super::{ColorLevel, LOGO, logo_width, print_banner};

    fn strip_ansi(value: &str) -> String {
        let mut out = String::new();
        let mut in_escape = false;
        for character in value.chars() {
            match (in_escape, character) {
                (false, '\x1b') => in_escape = true,
                (true, 'm') => in_escape = false,
                (true, _) => {}
                (false, other) => out.push(other),
            }
        }
        out
    }

    fn banner(level: ColorLevel, width: usize) -> String {
        let mut buffer = Vec::new();
        print_banner(&mut buffer, level, width, "1.2.3").expect("write banner");
        String::from_utf8(buffer).expect("utf-8 banner")
    }

    #[test]
    fn off_emits_no_escape_sequences() {
        assert!(!banner(ColorLevel::Off, 120).contains('\x1b'));
    }

    #[test]
    fn color_does_not_change_visible_glyphs() {
        let plain = banner(ColorLevel::Off, 120);
        for level in [ColorLevel::Ansi16, ColorLevel::TrueColor] {
            assert_eq!(strip_ansi(&banner(level, 120)), plain);
        }
    }

    #[test]
    fn narrow_terminal_uses_compact_ascii_form() {
        let text = strip_ansi(&banner(ColorLevel::TrueColor, 40));
        assert!(text.contains("CLEANFORGE") && text.contains("v1.2.3"));
        assert!(!text.contains('█'));
    }

    #[test]
    fn full_logo_fits_when_width_allows() {
        let text = banner(ColorLevel::Off, logo_width() + 2);
        assert!(text.contains('█'));
        assert!(
            text.lines()
                .all(|line| line.chars().count() <= logo_width() + 2)
        );
    }

    #[test]
    fn logo_rows_are_uniform_and_readable() {
        let width = logo_width();
        assert!(width >= 80);
        assert!(LOGO.iter().all(|row| row.chars().count() <= width));
        assert!(LOGO[0].contains("██"));
    }
}
