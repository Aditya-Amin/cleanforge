//! Shared presentation helpers for the guided cleanup flow.
//!
//! These helpers deliberately avoid engine vocabulary. Advanced screens keep
//! their existing binary formatter and technical labels.

use std::path::Path;

/// Format bytes with decimal units, matching common file managers.
#[must_use]
#[allow(clippy::cast_precision_loss)] // display precision only
pub fn format_size(bytes: u64) -> String {
    if bytes < 1_000 {
        return format!("{bytes} B");
    }
    let (value, unit) = if bytes < 1_000_000 {
        (bytes as f64 / 1_000.0, "kB")
    } else if bytes < 1_000_000_000 {
        (bytes as f64 / 1_000_000.0, "MB")
    } else if bytes < 1_000_000_000_000 {
        (bytes as f64 / 1_000_000_000.0, "GB")
    } else {
        (bytes as f64 / 1_000_000_000_000.0, "TB")
    };
    if value >= 100.0 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// Guided vocabulary. Details keeps the technical split.
pub const SAFE_TO_MOVE: &str = "Safe to move";
pub const LEFT_ALONE: &str = "Left alone";
pub const EVERYTHING_ELSE: &str = "Everything else";
pub const FREE: &str = "Free";
pub const MOVE_ACTION: &str = "Move safe items to the holding area";
pub const HOLDING_NOTE: &str = "Moved items stay in the holding area.";

/// One headline shared by Home and Summary.
#[must_use]
pub fn headline(safe_bytes: u64) -> String {
    format!(
        "{SAFE_TO_MOVE}: {} (estimate). {HOLDING_NOTE}",
        format_size(safe_bytes)
    )
}

/// Status for one category row after merging review and protected items.
#[must_use]
pub fn guided_status(safe_items: usize, left_items: usize) -> String {
    match (safe_items > 0, left_items > 0) {
        (true, true) => format!("{SAFE_TO_MOVE} + left alone"),
        (true, false) => SAFE_TO_MOVE.to_owned(),
        (false, true) => LEFT_ALONE.to_owned(),
        (false, false) => "—".to_owned(),
    }
}

/// Counts line shared by Home and Summary.
#[must_use]
pub fn counts_line(safe_items: usize, left_items: usize) -> String {
    format!(
        "{} safe to move · {} left alone",
        format_count(safe_items),
        format_count(left_items)
    )
}

/// Format an integer count with thousands separators.
#[must_use]
pub fn format_count(value: usize) -> String {
    let text = value.to_string();
    let mut out = String::with_capacity(text.len() + text.len() / 3);
    for (index, character) in text.chars().enumerate() {
        if index > 0 && (text.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(character);
    }
    out
}

/// Friendly name for a location that dominates used space.
#[must_use]
pub fn friendly_location(path: &Path) -> &'static str {
    let text = path.to_string_lossy().to_ascii_lowercase();
    if text.contains(".docker") || text.contains("docker.raw") || text.contains("docker.vm") {
        "Docker / VM images"
    } else if text.contains(".local/share/vm")
        || text.contains("virtualbox")
        || text.contains("vmware")
        || text.contains("qemu")
        || text.contains(".vdi")
        || text.contains(".vmdk")
    {
        "Virtual machine images"
    } else if text.contains(".npm") {
        "npm"
    } else if text.contains("pip") || text.contains("python") {
        "Python / pip"
    } else if text.contains("node_modules")
        || text.contains("/dist")
        || text.contains("/build")
        || text.contains(".next")
    {
        "Node.js builds"
    } else if text.contains(".opencode") {
        "OpenCode"
    } else if text.contains(".claude") {
        "Claude Code"
    } else if text.contains("/tmp") || text.contains("/.cache") || text.contains("temporary") {
        "Temporary files"
    } else {
        "Other files"
    }
}

/// Whether block/shade glyphs should be replaced with ASCII.
#[must_use]
pub fn ascii_glyphs() -> bool {
    std::env::var_os("CLEANFORGE_ASCII").is_some()
        || std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
        || std::env::var("TERM").is_ok_and(|term| term == "dumb")
}

/// Plain-language check failure.
pub const CHECK_FAILED: &str =
    "The check could not finish. Try again, or open details for technical information.";

/// Plain-language cleanup preparation failure.
pub const CLEANUP_FAILED: &str =
    "The cleanup could not be prepared. Try again, or open details for technical information.";

/// Plain-language cleanup result failure.
pub const CLEANUP_INCOMPLETE: &str =
    "The cleanup could not finish safely. Open details for technical information.";

/// Plain-language restore failure.
#[must_use]
pub fn plain_restore_error(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("conflict") || lower.contains("occupied") || lower.contains("exists") {
        "That item could not be put back because something already exists in its original place. Move it, then try again."
    } else {
        "That item could not be put back. Try again, or open details for technical information."
    }
}

/// Block glyph set for bars.
#[derive(Debug, Clone, Copy)]
pub struct BarGlyphs {
    /// Filled block for safe data.
    pub safe: char,
    /// Filled block for left-alone data.
    pub decision: char,
    /// Filled block for kept-safe data.
    pub kept: char,
    /// Filled block for everything else.
    pub untouched: char,
    /// Empty free-space block.
    pub free: char,
    /// Empty cell for non-disk bars.
    pub empty: char,
}

impl BarGlyphs {
    /// Unicode blocks.
    #[must_use]
    pub const fn unicode() -> Self {
        Self {
            safe: '█',
            decision: '█',
            kept: '█',
            untouched: '█',
            free: '░',
            empty: ' ',
        }
    }

    /// Plain ASCII fallback.
    #[must_use]
    pub const fn ascii() -> Self {
        Self {
            safe: '#',
            decision: '=',
            kept: '+',
            untouched: '.',
            free: ' ',
            empty: ' ',
        }
    }

    /// Unicode blocks, or ASCII when requested.
    #[must_use]
    pub fn current() -> Self {
        if ascii_glyphs() {
            Self::ascii()
        } else {
            Self::unicode()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BarGlyphs, format_count, format_size, friendly_location, guided_status, headline};
    use std::path::Path;

    #[test]
    fn sizes_use_decimal_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(999), "999 B");
        assert_eq!(format_size(1_500), "1.5 kB");
        assert_eq!(format_size(37_800_000), "37.8 MB");
        assert_eq!(format_size(137_000_000_000), "137 GB");
        assert!(!format_size(1_048_576).contains("KiB"));
    }

    #[test]
    fn counts_have_thousands_separators() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(57), "57");
        assert_eq!(format_count(1_245), "1,245");
    }

    #[test]
    fn friendly_locations_cover_vm_and_apps() {
        assert_eq!(
            friendly_location(Path::new("/home/u/.docker/desktop/vms/0/data/Docker.raw")),
            "Docker / VM images"
        );
        assert_eq!(
            friendly_location(Path::new("/home/u/.local/share/vm/session/disk.img")),
            "Virtual machine images"
        );
        assert_eq!(
            friendly_location(Path::new("/home/u/project/node_modules")),
            "Node.js builds"
        );
        assert_eq!(friendly_location(Path::new("/home/u/.npm/_cacache")), "npm");
        assert_eq!(
            friendly_location(Path::new("/var/tmp/leftover")),
            "Temporary files"
        );
        assert_eq!(
            friendly_location(Path::new("/home/u/unknown")),
            "Other files"
        );
    }

    #[test]
    fn ascii_glyph_set_is_distinct() {
        let glyphs = BarGlyphs::ascii();
        assert_eq!(glyphs.safe, '#');
        assert_ne!(glyphs.safe, glyphs.decision);
        assert_ne!(glyphs.kept, glyphs.safe);
        assert_ne!(glyphs.kept, glyphs.decision);
        assert_ne!(glyphs.untouched, glyphs.free);
        for glyph in [
            glyphs.safe,
            glyphs.decision,
            glyphs.kept,
            glyphs.untouched,
            glyphs.free,
            glyphs.empty,
        ] {
            assert!(glyph.is_ascii(), "{glyph:?} must be ASCII");
        }
    }

    #[test]
    fn unicode_glyph_set_uses_solid_blocks() {
        let glyphs = BarGlyphs::unicode();
        assert_eq!(glyphs.safe, '█');
        assert_eq!(glyphs.decision, glyphs.safe);
        assert_eq!(glyphs.kept, glyphs.safe);
        assert_eq!(glyphs.untouched, glyphs.safe);
        assert_eq!(glyphs.free, '░');
        assert_ne!(glyphs.free, glyphs.safe);
    }

    #[test]
    fn guided_status_merges_left_alone_items() {
        assert_eq!(guided_status(0, 3), "Left alone");
        assert_eq!(guided_status(2, 0), "Safe to move");
        assert_eq!(guided_status(2, 3), "Safe to move + left alone");
        assert!(!guided_status(2, 3).contains("kept"));
    }

    #[test]
    fn headline_uses_one_decimal_below_hundred() {
        assert_eq!(
            headline(12_300_000),
            "Safe to move: 12.3 MB (estimate). Moved items stay in the holding area."
        );
        assert_eq!(format_size(137_000_000_000), "137 GB");
    }
}
