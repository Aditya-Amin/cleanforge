//! Shared presentation helpers for the guided cleanup flow.
//!
//! These helpers deliberately avoid engine vocabulary. Advanced screens keep
//! their existing binary formatter and technical labels.

use std::path::Path;

/// Format bytes with binary units, matching the disk card and the
/// advanced formatter: `0 B`, `578 KiB`, `1.4 MiB`, `8.6 GiB`,
/// `127.2 GiB`. KiB values >= 10 display as integers; larger units
/// always carry one decimal. Integer arithmetic only.
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    const TIB: u64 = GIB * 1024;
    if bytes < KIB {
        return format!("{bytes} B");
    }
    let (unit, label): (u64, &str) = if bytes < MIB {
        (KIB, "KiB")
    } else if bytes < GIB {
        (MIB, "MiB")
    } else if bytes < TIB {
        (GIB, "GiB")
    } else {
        (TIB, "TiB")
    };
    let tenths = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
    if label == "KiB" && tenths >= 100 {
        format!("{} KiB", tenths / 10)
    } else {
        format!("{}.{} {label}", tenths / 10, tenths % 10)
    }
}

/// Compact token counts: `125`, `999`, `1K`, `1.3K`, `53.5K`, `200K`,
/// `1.25M`. Rounding is exact integer arithmetic (half-up).
#[must_use]
pub fn format_tokens(count: u64) -> String {
    if count < 1_000 {
        return count.to_string();
    }
    if count < 1_000_000 {
        let tenths = (count + 50) / 100;
        if tenths.is_multiple_of(10) {
            format!("{}K", tenths / 10)
        } else {
            format!("{}.{}K", tenths / 10, tenths % 10)
        }
    } else {
        let hundredths = (count + 5_000) / 10_000;
        let whole = hundredths / 100;
        let fraction = hundredths % 100;
        if fraction == 0 {
            format!("{whole}M")
        } else if fraction.is_multiple_of(10) {
            format!("{whole}.{}M", fraction / 10)
        } else {
            format!("{whole}.{fraction:02}M")
        }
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
    if lower.contains("permissions")
        || lower.contains("owner uid")
        || lower.contains("metadata refused")
        || lower.contains("metadata directory")
        || lower.contains("lock_error")
    {
        "CleanForge blocked this restore because quarantine metadata has an ownership or permission problem. Nothing was changed. Run `cleanforge quarantine permissions` to inspect; correct ownership/mode manually after review. CleanForge will not change permissions automatically."
    } else if lower.contains("busy")
        || lower.contains("lock_error")
        || lower.contains("another cleanforge instance")
    {
        "CleanForge is busy in another session. The requested action was not executed and no data was changed by this request. Inspect current state or retry after the other session finishes."
    } else if lower.contains("reservation") || lower.contains("reserved by") {
        "Another session holds a durable reservation for this item. Nothing was changed. Inspect the reservation or request explicit recovery review; a new session cannot take it over automatically."
    } else if lower.contains("conflict") || lower.contains("occupied") || lower.contains("exists") {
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
    use super::{
        BarGlyphs, format_count, format_size, format_tokens, friendly_location, guided_status,
        headline,
    };
    use std::path::Path;

    #[test]
    fn sizes_use_binary_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(999), "999 B");
        assert_eq!(format_size(1_500), "1.5 KiB");
        assert_eq!(format_size(578 * 1024), "578 KiB");
        assert_eq!(format_size(37_800_000), "36.0 MiB");
        assert_eq!(format_size(137_000_000_000), "127.6 GiB");
        assert_eq!(format_size(1_048_576), "1.0 MiB");
    }

    #[test]
    fn token_counts_are_compact_and_exact_at_boundaries() {
        assert_eq!(format_tokens(0), "0");
        assert_eq!(format_tokens(125), "125");
        assert_eq!(format_tokens(999), "999");
        assert_eq!(format_tokens(1_000), "1K");
        assert_eq!(format_tokens(1_250), "1.3K");
        assert_eq!(format_tokens(53_493), "53.5K");
        assert_eq!(format_tokens(200_000), "200K");
        assert_eq!(format_tokens(999_999), "1000K");
        assert_eq!(format_tokens(1_250_000), "1.25M");
        assert_eq!(format_tokens(1_000_000), "1M");
        assert_eq!(format_tokens(1_500_000), "1.5M");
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
            "Safe to move: 11.7 MiB (estimate). Moved items stay in the holding area."
        );
        assert_eq!(format_size(137_000_000_000), "127.6 GiB");
    }

    #[test]
    fn restore_error_explains_metadata_permission_blocks_not_busy() {
        let message = "metadata directory /tmp/q lacks owner access; permissions problem";
        let text = super::plain_restore_error(message);
        assert!(text.contains("ownership or permission problem"), "{text}");
        assert!(text.contains("cleanforge quarantine permissions"), "{text}");
        assert!(!text.contains("busy in another session"), "{text}");
    }
}
