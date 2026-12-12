//! Time without a date library: the NAS reports local time as text, so it is handled as
//! "seconds since 1970 on the NAS's wall clock" and only ever compared with other NAS times.
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `2026-12-13 10:20:30` (also with `/`, a `T`, or without seconds or time) as NAS seconds.
pub fn parse_nas_time(text: &str) -> Option<i64> {
    let numbers: Vec<i64> = text
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let (date, time) = match numbers[..] {
        [y, m, d] => ([y, m, d], [0, 0, 0]),
        [y, m, d, h, mi] => ([y, m, d], [h, mi, 0]),
        [y, m, d, h, mi, s] => ([y, m, d], [h, mi, s]),
        _ => return None,
    };
    let [y, m, d] = date;
    let [h, mi, s] = time;
    let valid = (1970..=9999).contains(&y)
        && (1..=12).contains(&m)
        && (1..=31).contains(&d)
        && (0..24).contains(&h)
        && (0..60).contains(&mi)
        && (0..61).contains(&s);
    valid.then(|| days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// The form `model::logs` compares as text.
pub fn format_nas_time(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        t / 3600,
        t % 3600 / 60,
        t % 60
    )
}

/// UTC, for the webhook body.
pub fn rfc3339(epoch: i64) -> String {
    format_nas_time(epoch).replacen(' ', "T", 1) + "Z"
}

/// Seconds the NAS has been up: plain seconds or `H:MM:SS` (hours can pass 24).
pub fn parse_uptime(text: &str) -> Option<u64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let parts: Vec<u64> = t
        .split(':')
        .map(|p| p.trim().parse().ok())
        .collect::<Option<_>>()?;
    match parts[..] {
        [s] => Some(s),
        [h, m, s] if m < 60 && s < 60 => Some(h * 3600 + m * 60 + s),
        _ => None,
    }
}

/// `90s`, `30m`, `2h`, `1d` as seconds.
pub fn parse_relative(text: &str) -> Option<i64> {
    let t = text.trim();
    let unit = t.chars().last()?;
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return None,
    };
    let n: i64 = t[..t.len() - 1].parse().ok()?;
    (n > 0).then(|| n.checked_mul(factor)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nas_time_round_trips() {
        let t = parse_nas_time("2026-12-13 10:20:30").unwrap();
        assert_eq!(format_nas_time(t), "2026-12-13 10:20:30");
        assert_eq!(parse_nas_time("2026/12/13 10:20:30"), Some(t));
        assert_eq!(parse_nas_time("2026-12-13T10:20:30"), Some(t));
        assert_eq!(parse_nas_time("2026-12-13 10:20"), Some(t - 30));
        assert_eq!(parse_nas_time("1970-01-01 00:00:00"), Some(0));
        assert_eq!(format_nas_time(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(rfc3339(t), "2026-12-13T10:20:30Z");
        for bad in [
            "",
            "soon",
            "2026-13-01 00:00:00",
            "2026-12-13 25:00:00",
            "12-13",
        ] {
            assert_eq!(parse_nas_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn uptime_and_relative_times() {
        assert_eq!(parse_uptime("3600"), Some(3600));
        assert_eq!(parse_uptime("2354:12:55"), Some(2354 * 3600 + 12 * 60 + 55));
        assert_eq!(parse_uptime("1:99:00"), None);
        assert_eq!(parse_uptime("up"), None);
        assert_eq!(parse_relative("30m"), Some(1800));
        assert_eq!(parse_relative("2h"), Some(7200));
        assert_eq!(parse_relative("0h"), None);
        assert_eq!(parse_relative("h"), None);
        assert_eq!(parse_relative("2026-12-13"), None);
    }
}
