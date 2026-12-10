//! Minimal UTC timestamp helpers.
//!
//! CleanForge records timestamps in two places (state, history) and does not
//! need date parsing, time zones or calendars. A hand-rolled RFC 3339
//! formatter keeps a date/time dependency out of the binary; the conversion is
//! covered by unit tests against known instants.

use std::time::{SystemTime, UNIX_EPOCH};

const MILLIS_PER_SECOND: u64 = 1_000;
const MILLIS_PER_DAY: u64 = 86_400 * MILLIS_PER_SECOND;

/// Current wall-clock time as milliseconds since the Unix epoch.
///
/// Returns `0` if the system clock is set before 1970, which is preferable to
/// panicking inside a diagnostic tool.
#[must_use]
pub fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Format milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
#[must_use]
pub fn format_rfc3339_millis(unix_millis: u64) -> String {
    let days = i64::try_from(unix_millis / MILLIS_PER_DAY).unwrap_or(0);
    let millis_of_day = unix_millis % MILLIS_PER_DAY;
    let seconds_of_day = millis_of_day / MILLIS_PER_SECOND;
    let millis = millis_of_day % MILLIS_PER_SECOND;

    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Convert days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`.
///
/// This is the standard "civil from days" algorithm (Howard Hinnant), valid for
/// the whole `i64` range used here.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = u64::try_from(shifted - era * 146_097).unwrap_or(0);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = i64::try_from(year_of_era).unwrap_or(0) + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_position = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * month_position + 2) / 5 + 1).unwrap_or(1);
    let month = if month_position < 10 {
        u32::try_from(month_position + 3).unwrap_or(1)
    } else {
        u32::try_from(month_position - 9).unwrap_or(1)
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::{civil_from_days, format_rfc3339_millis};

    #[test]
    fn formats_the_epoch() {
        assert_eq!(format_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn formats_a_known_instant() {
        // 2023-11-14T22:13:20Z
        assert_eq!(
            format_rfc3339_millis(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn formats_a_leap_day() {
        // 2024-02-29T12:00:00Z
        assert_eq!(
            format_rfc3339_millis(1_709_208_000_000),
            "2024-02-29T12:00:00.000Z"
        );
    }

    #[test]
    fn civil_conversion_handles_negative_and_large_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }
}
