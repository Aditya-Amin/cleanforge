//! Size formatting.

const KIB: u64 = 1024;
const MIB: u64 = KIB * 1024;
const GIB: u64 = MIB * 1024;
const TIB: u64 = GIB * 1024;

/// Format a byte count for human-readable output.
///
/// Integer arithmetic only: exact byte counts are always available in JSON, and
/// avoiding floating point keeps huge values from losing precision or printing
/// as `inf`.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    if bytes < KIB {
        return format!("{bytes} B");
    }

    let (unit, label) = if bytes < MIB {
        (KIB, "KiB")
    } else if bytes < GIB {
        (MIB, "MiB")
    } else if bytes < TIB {
        (GIB, "GiB")
    } else {
        (TIB, "TiB")
    };

    let tenths = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
    format!("{}.{} {label}", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use super::format_bytes;

    #[test]
    fn formats_bytes_below_one_kib_exactly() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1), "1 B");
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn formats_kibibytes_with_one_decimal() {
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(16 * 1024), "16.0 KiB");
        assert_eq!(format_bytes(500 * 1024), "500.0 KiB");
    }

    #[test]
    fn formats_mebibytes_and_gibibytes() {
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(1536 * 1024), "1.5 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn does_not_overflow_at_the_type_limit() {
        let formatted = format_bytes(u64::MAX);
        assert!(
            formatted.ends_with(" TiB"),
            "unexpected output: {formatted}"
        );
    }

    #[test]
    fn formats_terabytes() {
        assert_eq!(format_bytes(2 * (1u64 << 40) + (1u64 << 39)), "2.5 TiB");
    }
}
