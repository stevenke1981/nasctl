//! Scheduled snapshots of shared folders. Owned by the security package.
use super::{list, number, text};
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::Value;

const SNAPSHOT: &str = "SYNO.Core.Share.Snapshot";
const RETENTION: &str = "SYNO.DisasterRecovery.Retention";

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ShareSnapshots {
    pub share: String,
    /// `None`: no schedule exists.
    pub schedule_enabled: Option<bool>,
    /// Age of the newest snapshot a schedule took; `None` when there is none.
    pub newest_scheduled_hours: Option<f64>,
    /// The immutable-snapshot lock is on.
    pub locked: bool,
    /// The model supports that lock. Without support a lock silently stops scheduled snapshots.
    pub lock_supported: bool,
    /// Why this share could not be read. The other fields mean nothing then.
    pub unreadable: Option<String>,
}

/// The state of `shares`, or of every shared folder when it is empty. `Err` only when nothing can
/// be read at all, e.g. because Snapshot Replication is not installed (`Error::is_unsupported`).
pub fn load(dsm: &dyn Dsm, shares: &[String]) -> Result<Vec<ShareSnapshots>> {
    load_at(dsm, shares, Timestamp::now())
}

/// Names of all shared folders, also those this account cannot open.
pub fn all_shares(dsm: &dyn Dsm) -> Result<Vec<String>> {
    let v = dsm.call(&Call::read("SYNO.Core.Share", "list").version(1))?;
    Ok(list(&v, "shares")
        .iter()
        .map(|s| text(s, "name"))
        .filter(|n| !n.is_empty())
        .collect())
}

fn load_at(dsm: &dyn Dsm, shares: &[String], now: Timestamp) -> Result<Vec<ShareSnapshots>> {
    let names = if shares.is_empty() {
        all_shares(dsm)?
    } else {
        shares.to_vec()
    };
    // Without Snapshot Replication there is no lock at all. Any other error leaves the lock
    // unknown, and then no share may look healthy.
    let lock = match dsm.call(&Call::read(RETENTION, "info").version(1)) {
        Ok(v) if v["adv_features"].is_null() => Ok(Lock::Unknown),
        Ok(v) => Ok(Lock::Supported(mentions_worm(&v["adv_features"]))),
        Err(e) if e.is_unsupported() => Ok(Lock::NoPackage),
        Err(e) => Err(e.to_string()),
    };
    let mut out = Vec::new();
    let mut unsupported = None;
    let mut readable = false;
    for share in names {
        let one = match &lock {
            Ok(supported) => one(dsm, &share, *supported, now),
            Err(e) => Err(Error::failed(e.clone())),
        };
        out.push(match one {
            Ok(s) => {
                readable = true;
                s
            }
            Err(e) => {
                let s = ShareSnapshots {
                    share,
                    unreadable: Some(e.to_string()),
                    ..Default::default()
                };
                if e.is_unsupported() {
                    unsupported = Some(e);
                } else {
                    readable = true;
                }
                s
            }
        });
    }
    match unsupported {
        Some(e) if !readable => Err(e),
        _ => Ok(out),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Lock {
    NoPackage,
    Supported(bool),
    /// Judging an active lock as unsupported would get a good lock removed.
    Unknown,
}

fn mentions_worm(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains("worm"),
        Value::Array(a) => a.iter().any(mentions_worm),
        Value::Object(o) => o
            .iter()
            .any(|(k, v)| k.contains("worm") && v.as_bool().unwrap_or(true)),
        _ => false,
    }
}

fn one(dsm: &dyn Dsm, share: &str, lock: Lock, now: Timestamp) -> Result<ShareSnapshots> {
    let call = |method| Call::read(SNAPSHOT, method).arg("name", share);
    let schedule = dsm.call(&call("get_schedule").version(1))?;
    let taken = dsm.call(
        &call("list")
            .version(2)
            .arg("additional", vec!["schedule_snapshot"]),
    )?;
    let locked = match lock {
        Lock::NoPackage => false,
        Lock::Supported(_) | Lock::Unknown => {
            let v = dsm.call(
                &Call::read(RETENTION, "get_worm_lock")
                    .version(1)
                    .arg("name", share)
                    .arg("type", "Share"),
            )?;
            flag(&v["worm_lock_enable"])
                .ok_or_else(|| Error::failed("DSM does not say whether the lock is on"))?
        }
    };
    if locked && lock == Lock::Unknown {
        return Err(Error::failed(
            "the lock is on, but DSM does not say whether this model supports it",
        ));
    }
    Ok(ShareSnapshots {
        share: share.to_string(),
        schedule_enabled: schedule_enabled(&schedule)?,
        newest_scheduled_hours: newest(&taken, now)?,
        locked,
        lock_supported: lock == Lock::Supported(true),
        unreadable: None,
    })
}

/// DSM sends switches as `true`, `1` or `"yes"`, depending on the API.
pub(crate) fn flag(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        Value::String(s) => match s.trim() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn schedule_enabled(v: &Value) -> Result<Option<bool>> {
    let task = match &v["task_id"] {
        Value::String(s) => s.trim().parse().ok(),
        n => n.as_i64(),
    };
    if task == Some(-1) {
        return Ok(None);
    }
    flag(&v["enable_snapshot_schedule"])
        .map(Some)
        .ok_or_else(|| Error::failed("DSM does not say whether a schedule exists"))
}

fn newest(v: &Value, now: Timestamp) -> Result<Option<f64>> {
    /// Snapshots from the future would look fresh forever; a little clock skew is normal.
    const SKEW_HOURS: f64 = 1.0;
    let scheduled: Vec<_> = list(v, "snapshots")
        .iter()
        .filter(|s| {
            flag(&s["schedule_snapshot"]).or(flag(&s["additional"]["schedule_snapshot"]))
                == Some(true)
        })
        .collect();
    let ages: Vec<f64> = scheduled
        .iter()
        .filter_map(|s| snapshot_time(&text(s, "time")))
        .map(|t| (now.as_second() - t.as_second()) as f64 / 3600.0)
        .collect();
    if ages.is_empty() && !scheduled.is_empty() {
        return Err(Error::failed("cannot read the times of the snapshots"));
    }
    let newest = ages
        .into_iter()
        .filter(|a| *a >= -SKEW_HOURS)
        .min_by(f64::total_cmp);
    Ok(newest.map(|a| (a.max(0.0) * 10.0).round() / 10.0))
}

/// `GMT+08-2026.10.30-03.30.01`; the offset counts east of Greenwich, unlike POSIX `TZ`.
fn snapshot_time(name: &str) -> Option<Timestamp> {
    let rest = name.strip_prefix("GMT")?;
    let (sign, rest) = match rest.chars().next()? {
        '+' => (1, &rest[1..]),
        '-' => (-1, &rest[1..]),
        _ => return None,
    };
    let (offset, rest) = rest.split_once('-')?;
    let digits: String = offset.chars().filter(|c| *c != ':').collect();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (hours, minutes) = digits.split_at(digits.len().min(2));
    let seconds = sign
        * (hours.parse::<i64>().ok()? * 3600
            + if minutes.is_empty() {
                0
            } else {
                minutes.parse::<i64>().ok()? * 60
            });
    let (date, time) = rest.split_once('-')?;
    let text = format!("{}T{}Z", date.replace('.', "-"), time.replace('.', ":"));
    let utc: Timestamp = text.parse().ok()?;
    Timestamp::from_second(utc.as_second() - seconds).ok()
}

/// Whether a retention policy is already set. `None`: DSM's answer does not tell.
pub fn has_retention(v: &Value) -> Option<bool> {
    number(v, "policyType").map(|p| p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    fn now() -> Timestamp {
        "2026-10-30T03:30:01Z".parse().unwrap()
    }

    fn nas() -> FakeDsm {
        FakeDsm::new()
            .on(
                "SYNO.Core.Share",
                "list",
                json!({"shares": [{"name": "docs"}]}),
            )
            .on(RETENTION, "info", json!({"adv_features": ["worm"]}))
            .on(
                RETENTION,
                "get_worm_lock",
                json!({"worm_lock_enable": true}),
            )
            .on(
                SNAPSHOT,
                "get_schedule",
                json!({"enable_snapshot_schedule": true, "task_id": 7}),
            )
            .on(
                SNAPSHOT,
                "list",
                json!({"snapshots": [
                    {"time": "GMT+08-2026.10.28-03.30.01", "schedule_snapshot": true},
                    {"time": "GMT+08-2026.10.30-01.30.01", "schedule_snapshot": true},
                    {"time": "GMT+08-2026.10.30-11.00.00", "schedule_snapshot": false},
                    {"time": "GMT+08-2027.10.30-11.00.00", "schedule_snapshot": true},
                ]}),
            )
    }

    #[test]
    fn only_scheduled_snapshots_count_and_none_from_the_future() {
        let s = &load_at(&nas(), &[], now()).unwrap()[0];
        assert_eq!(s.share, "docs");
        assert_eq!(s.schedule_enabled, Some(true));
        assert_eq!(s.newest_scheduled_hours, Some(10.0));
        assert!(s.locked && s.lock_supported);
        assert_eq!(s.unreadable, None);
    }

    #[test]
    fn a_missing_schedule_is_not_a_disabled_one() {
        let dsm = nas()
            .on(
                SNAPSHOT,
                "get_schedule",
                json!({"enable_snapshot_schedule": false, "task_id": -1}),
            )
            .on(SNAPSHOT, "list", json!({"snapshots": []}));
        let s = &load_at(&dsm, &["docs".into()], now()).unwrap()[0];
        assert_eq!(s.schedule_enabled, None);
        assert_eq!(s.newest_scheduled_hours, None);
    }

    #[test]
    fn an_unreadable_part_makes_the_share_unreadable() {
        for (api, method) in [
            (SNAPSHOT, "get_schedule"),
            (SNAPSHOT, "list"),
            (RETENTION, "get_worm_lock"),
            (RETENTION, "info"),
        ] {
            let s = &load_at(&nas().fails(api, method, 105), &[], now()).unwrap()[0];
            let reason = s.unreadable.as_deref().unwrap();
            assert!(reason.contains("105"), "{method}: {reason}");
        }
        let odd = nas().on(RETENTION, "info", json!({}));
        assert!(load_at(&odd, &[], now()).unwrap()[0].unreadable.is_some());
        let odd = odd.on(
            RETENTION,
            "get_worm_lock",
            json!({"worm_lock_enable": false}),
        );
        assert!(load_at(&odd, &[], now()).unwrap()[0].unreadable.is_none());
        let odd = nas().on(SNAPSHOT, "get_schedule", json!({}));
        assert!(load_at(&odd, &[], now()).unwrap()[0].unreadable.is_some());
        let odd = nas().on(
            SNAPSHOT,
            "list",
            json!({"snapshots": [{"time": "?", "schedule_snapshot": true}]}),
        );
        assert!(load_at(&odd, &[], now()).unwrap()[0].unreadable.is_some());
    }

    #[test]
    fn missing_packages() {
        let dsm = nas().fails(RETENTION, "info", 102);
        let s = &load_at(&dsm, &[], now()).unwrap()[0];
        assert!(!s.locked && !s.lock_supported && s.unreadable.is_none());
        let e = load_at(&nas().fails(SNAPSHOT, "get_schedule", 102), &[], now()).unwrap_err();
        assert!(e.is_unsupported());
    }

    #[test]
    fn snapshot_times() {
        let t = |s: &str| snapshot_time(s).map(|t| t.to_string());
        let utc = Some("2026-10-29T19:30:01Z".to_string());
        assert_eq!(t("GMT+08-2026.10.30-03.30.01"), utc);
        assert_eq!(t("GMT+05:30-2026.10.30-01.00.01"), utc);
        assert_eq!(t("GMT+0530-2026.10.30-01.00.01"), utc);
        assert_eq!(t("GMT-03-2026.10.29-16.30.01"), utc);
        for bad in [
            "",
            "GMT",
            "GMT+x-2026.10.30-03.30.01",
            "GMT+08-2026.13.30-03.30.01",
        ] {
            assert_eq!(t(bad), None, "{bad}");
        }
    }
}
