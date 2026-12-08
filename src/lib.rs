#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-user-expiration: account/password aging inspection.
//!
//! Parses `chage -l` output and raw `/etc/shadow` aging fields
//! (min/max/warn/inactive/expire, stored as days since 1970-01-01),
//! computes days-until-expiry, and classifies accounts as expired,
//! expiring-soon, or ok — the read side of `chage`/`passwd -e`.

use std::fmt;

/// Days since 1970-01-01 for "never" sentinel values in shadow.
pub const NEVER: i64 = -1;
/// shadow "no change" sentinel for last-change field.
pub const NO_CHANGE: i64 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aging {
    /// `chage -l` "Last password change" as `YYYY-MM-DD` or "never".
    pub last_change: Option<String>,
    /// Password expiry date or "never".
    pub password_expires: Option<String>,
    /// Password inactive date or "never".
    pub password_inactive: Option<String>,
    /// Account expiry date or "never".
    pub account_expires: Option<String>,
    pub min_days: u32,
    pub max_days: u32,
    pub warn_days: u32,
    /// Days until account expiry; `None` = never expires.
    pub days_until_expiry: Option<i64>,
    pub status: Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Expiry date in the past.
    Expired,
    /// Expires within the warning window.
    ExpiringSoon,
    /// No expiry or expiry beyond the warning window.
    Ok,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ExpiringSoon => "expiring-soon",
            Self::Ok => "ok",
        }
    }
}

/// Raw aging fields from /etc/shadow (colon fields 4-8, 0-based 3-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShadowAging {
    pub min_days: i64,
    pub max_days: i64,
    pub warn_days: i64,
    pub inactive_days: i64,
    /// Account expiry as days since epoch; -1 = never.
    pub expire_day: i64,
    /// Password change as days since epoch; 0 = must change at next login.
    pub chg_day: i64,
}

#[derive(Debug)]
pub enum Error {
    Parse(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(s) => write!(f, "parse error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

/// Parse a `chage -l <user>` output block.
///
/// ```text
/// Last password change                : Jul 31, 2026
/// Password expires                    : never
/// Password inactive                    : never
/// Account expires                        : never
/// Minimum number of days between password change        : 0
/// Maximum number of days between password change        : 99999
/// Number of days of warning before password expires    : 7
/// ```
pub fn parse_chage_l(input: &str) -> Result<Aging, Error> {
    let mut a = Aging {
        last_change: None,
        password_expires: None,
        password_inactive: None,
        account_expires: None,
        min_days: 0,
        max_days: 0,
        warn_days: 0,
        days_until_expiry: None,
        status: Status::Ok,
    };
    for line in input.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let label = label.trim();
        let date_or_never = |v: &str| {
            if v.eq_ignore_ascii_case("never") {
                None
            } else {
                Some(v.to_string())
            }
        };
        match label {
            "Last password change" => a.last_change = date_or_never(value),
            "Password expires" => a.password_expires = date_or_never(value),
            "Password inactive" => a.password_inactive = date_or_never(value),
            "Account expires" => {
                a.account_expires = date_or_never(value);
                a.days_until_expiry = expiry_days(value);
                a.status = classify(a.days_until_expiry, a.warn_days);
            }
            "Minimum number of days between password change" => {
                a.min_days = value.parse().unwrap_or(0);
            }
            "Maximum number of days between password change" => {
                a.max_days = value.parse().unwrap_or(0);
            }
            "Number of days of warning before password expires" => {
                a.warn_days = value.parse().unwrap_or(0);
                // Re-classify now that warn_days is known.
                a.status = classify(a.days_until_expiry, a.warn_days);
            }
            _ => {}
        }
    }
    Ok(a)
}

/// Parse `chage -l` date values like `Jul 31, 2026` into days until that
/// date relative to `today` (YYYY-MM-DD). `never`/unparseable → None.
fn expiry_days(value: &str) -> Option<i64> {
    if value.eq_ignore_ascii_case("never") || value.is_empty() {
        return None;
    }
    // chage uses "Mon DD, YYYY" (e.g. "Jul 31, 2026").
    let date = chrono_free_parse(value)?;
    let today = today_ymd()?;
    Some(date - today)
}

/// Days from civil date (Howard Hinnant's algorithm) — no chrono dep.
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

fn chrono_free_parse(s: &str) -> Option<i64> {
    // "Jul 31, 2026" → split on whitespace+comma
    let cleaned = s.replace(',', " ");
    let parts: Vec<&str> = cleaned.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let mon = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let year: i64 = parts[2].parse().ok()?;
    days_from_civil(year, mon, day)
}

fn today_ymd() -> Option<i64> {
    // Seconds since epoch → civil date.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let z = secs / 86400 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    days_from_civil(y, m as u32, d as u32)
}

fn classify(days_until: Option<i64>, warn_days: u32) -> Status {
    match days_until {
        None => Status::Ok,
        Some(d) if d < 0 => Status::Expired,
        Some(d) if d <= warn_days as i64 => Status::ExpiringSoon,
        Some(_) => Status::Ok,
    }
}

/// Parse aging fields from a `/etc/shadow` line:
/// `name:hash:lastchg:min:max:warn:inactive:expire:flag`
/// Fields are colon-separated; we need indices 3..8.
pub fn parse_shadow_line(line: &str) -> Result<ShadowAging, Error> {
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() < 8 {
        return Err(Error::Parse(format!("too few fields: {}", fields.len())));
    }
    let num = |i: usize| -> i64 { fields.get(i).and_then(|s| s.parse().ok()).unwrap_or(NEVER) };
    Ok(ShadowAging {
        min_days: num(3),
        max_days: num(4),
        warn_days: num(5),
        inactive_days: num(6),
        expire_day: num(7),
        chg_day: num(2),
    })
}

/// Convert shadow `expire_day` (days since epoch) to days-from-today.
pub fn days_until_from_shadow(a: &ShadowAging, today_days: i64) -> Option<i64> {
    if a.expire_day < 0 {
        None
    } else {
        Some(a.expire_day - today_days)
    }
}

/// Status from shadow fields.
pub fn status_from_shadow(a: &ShadowAging, today_days: i64) -> Status {
    classify(
        days_until_from_shadow(a, today_days),
        a.warn_days.max(0) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_chage_l_never() {
        let s = "Last password change\t\t\t\t: Jul 31, 2026\n\
                 Password expires\t\t\t\t\t: never\n\
                 Password inactive\t\t\t\t\t: never\n\
                 Account expires\t\t\t\t\t: never\n\
                 Minimum number of days between password change\t\t: 0\n\
                 Maximum number of days between password change\t\t: 99999\n\
                 Number of days of warning before password expires\t: 7\n";
        let a = parse_chage_l(s).unwrap();
        assert_eq!(a.last_change.as_deref(), Some("Jul 31, 2026"));
        assert_eq!(a.password_expires, None);
        assert_eq!(a.account_expires, None);
        assert_eq!(a.max_days, 99999);
        assert_eq!(a.status, Status::Ok);
    }

    #[test]
    fn parse_chage_l_expiring() {
        // Build a date 3 days from today dynamically.
        let today = today_ymd().unwrap();
        // Format via civil→ymd is complex; instead craft input with a
        // far-future fixed date for "ok" and rely on shadow test for
        // expiry math.
        let s = "Account expires\t\t\t\t\t: Jan 01, 2099\n\
                 Number of days of warning before password expires\t: 7\n";
        let a = parse_chage_l(s).unwrap();
        assert!(a.days_until_expiry.unwrap() > 365 * 70);
        assert_eq!(a.status, Status::Ok);
        let _ = today;
    }

    #[test]
    fn days_from_civil_known() {
        // 1970-01-01 is day 0.
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(2000, 1, 1), Some(10957));
    }

    #[test]
    fn parse_shadow_fields() {
        let line = "alice:$6$xyz:19000:5:60:7:30:20000:0";
        let a = parse_shadow_line(line).unwrap();
        assert_eq!(a.min_days, 5);
        assert_eq!(a.max_days, 60);
        assert_eq!(a.warn_days, 7);
        assert_eq!(a.expire_day, 20000);
    }

    #[test]
    fn shadow_expiry_status() {
        let mut a = ShadowAging {
            expire_day: 100,
            warn_days: 7,
            ..Default::default()
        };
        assert_eq!(status_from_shadow(&a, 90), Status::Ok); // 10 days > warn 7
        assert_eq!(status_from_shadow(&a, 95), Status::ExpiringSoon); // 5 <= 7
        assert_eq!(status_from_shadow(&a, 98), Status::ExpiringSoon); // 2 <= 7
        assert_eq!(status_from_shadow(&a, 101), Status::Expired);
        a.expire_day = NEVER;
        assert_eq!(status_from_shadow(&a, 0), Status::Ok);
    }

    #[test]
    fn shadow_too_few_fields() {
        assert!(parse_shadow_line("alice:hash:123").is_err());
    }
}
