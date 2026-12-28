//! UTC times as the files hold them: seconds since 1970, `YYYY-MM-DDTHH:MM:SSZ` and `YYYY-MM-DD`.

/// Seconds in a day.
pub const DAY: i64 = 86_400;

/// Now, in seconds since 1970. (**Test seam, debug builds only:** `QUIS_TEST_CLOCK_MOVED_S` moves it, so that a day can pass
/// for what is counted and for a team's report.)
pub fn now() -> i64 {
    #[cfg(debug_assertions)]
    if let Some(moved) = std::env::var("QUIS_TEST_CLOCK_MOVED_S").ok().and_then(|v| v.parse::<i64>().ok()) {
        return real().saturating_add(moved);
    }
    real()
}

fn real() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// The proleptic Gregorian date of `days` since 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// Days since 1970-01-01 of a date that exists.
fn days_of(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    // A date that doesn't exist (2026-02-30) lands on another.
    ((1..=12).contains(&month) && civil(days) == (year, month, day)).then_some(days)
}

/// `YYYY-MM-DDTHH:MM:SSZ`. The years 0 to 9999, which is as far as the format goes.
pub fn text(at: i64) -> String {
    let at = at.clamp(-62_167_219_200, 253_402_300_799);
    let s = at.rem_euclid(DAY);
    format!("{}T{:02}:{:02}:{:02}Z", day(at), s / 3600, s / 60 % 60, s % 60)
}

/// `YYYY-MM-DD`, the UTC day.
pub fn day(at: i64) -> String {
    let (y, m, d) = civil(at.clamp(-62_167_219_200, 253_402_300_799).div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

fn digits(text: &[u8]) -> Option<i64> {
    text.iter().all(u8::is_ascii_digit).then(|| text.iter().fold(0, |n, b| n * 10 + i64::from(b - b'0')))
}

/// The first second of the day `YYYY-MM-DD`; `None` for anything else.
pub fn parse_day(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(&b[..4])?, digits(&b[5..7])?, digits(&b[8..])?);
    Some(days_of(y, m as u32, d as u32)? * DAY)
}

/// The second `YYYY-MM-DDTHH:MM:SSZ` names; `None` for anything else.
pub fn parse(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let (h, m, s) = (digits(&b[11..13])?, digits(&b[14..16])?, digits(&b[17..19])?);
    let day = parse_day(text.get(..10)?)?;
    (h < 24 && m < 60 && s < 60).then_some(day + h * 3600 + m * 60 + s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_go_there_and_back() {
        for (at, t) in [
            (0, "1970-01-01T00:00:00Z"),
            (1_798_069_801, "2026-12-23T23:50:01Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
        ] {
            assert_eq!(text(at), t);
            assert_eq!(parse(t), Some(at), "{t}");
            assert_eq!(day(at), t[..10]);
        }
        // Every day of 400 years, once.
        for days in 0..146_097 {
            let d = day(days * DAY);
            assert_eq!(parse_day(&d), Some(days * DAY), "{d}");
        }
    }

    #[test]
    fn what_is_no_time_is_none() {
        for t in ["", "2026-12-23", "2026-12-23T23:50:01", "2026-12-23T24:00:00Z", "2026-12-23T23:60:00Z", "2026-12-23T23:00:60Z",
                  "2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-12-23 23:50:01Z", "+026-12-23T23:50:01Z",
                  "2026-12-23T23:50:0éZ", "é26-12-23T23:50:01Z"] {
            assert_eq!(parse(t), None, "{t}");
        }
        for t in ["2026-12-3", "2026-02-29", "2026-12-23T", "2026/12/23", "é26-12-23", "2026-12-00"] {
            assert_eq!(parse_day(t), None, "{t}");
        }
        // A clock far off still gives a day of the format's length.
        assert_eq!(day(i64::MAX), "9999-12-31");
        assert_eq!(text(i64::MIN), "0000-01-01T00:00:00Z");
    }
}
