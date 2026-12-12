//! Snapshot changes. The one rule that matters here: nothing may let DSM delete old snapshots
//! while the files are, or may already be, encrypted. Those snapshots are the way back.
use super::Args;
use super::plan::{Action, Change, Check, Plan, Step};
use crate::commands::security::ransom_scan;
use crate::commands::security::{audit::SCAN_TIMEOUT, state};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::model::snapshots::{self, ShareSnapshots, has_retention, not_installed};
use serde_json::{Value, json};

pub const SNAPSHOT: &str = "SYNO.Core.Share.Snapshot";
pub const RETENTION: &str = "SYNO.DisasterRecovery.Retention";
/// "Keep the snapshots of the last `retainDay` days."
pub const BY_DAYS: u64 = 64;

enum Retention {
    /// Snapshot Replication is not installed: nothing deletes snapshots.
    NotOffered,
    None(Value),
    Set,
    /// Treated as `Set` wherever something could be deleted.
    Unknown(String),
}

fn retention(dsm: &dyn Dsm, share: &str) -> Retention {
    let call = Call::read(RETENTION, "get").version(1).arg("name", share);
    match dsm.call(&call) {
        Ok(v) => match has_retention(&v) {
            Some(true) => Retention::Set,
            Some(false) => Retention::None(v),
            None => Retention::Unknown("DSM does not say whether a retention is set".into()),
        },
        Err(e) if not_installed(&e) => Retention::NotOffered,
        Err(e) => Retention::Unknown(e.to_string()),
    }
}

/// Runs the ransomware scan when the first change needs it, at most once.
struct Evidence<'a> {
    ctx: &'a Ctx,
    accepted: bool,
    answer: Option<Result<(), String>>,
}

impl Evidence<'_> {
    fn allows_deletion(&mut self, plan: &mut Plan) -> Result<(), String> {
        if self.accepted {
            return Ok(());
        }
        if let Some(a) = &self.answer {
            return a.clone();
        }
        let answer = match ransom_scan::scan(&*self.ctx.dsm, SCAN_TIMEOUT) {
            Ok(scan) => {
                let verdict = if scan.clean() {
                    Ok(())
                } else {
                    Err(format!(
                        "old snapshots may be needed to get files back: {}. \
                         --accept-snapshot-rotation does it anyway",
                        scan.describe()
                    ))
                };
                plan.scan = Some(scan);
                verdict
            }
            Err(e) => Err(format!(
                "the search for encrypted files failed, and old snapshots may be needed: {e}"
            )),
        };
        self.answer = Some(answer.clone());
        answer
    }
}

/// Why a retention of `days` days may not be set: DSM would delete what is older at once, also
/// snapshots that somebody took by hand and wants to keep.
fn deletes_at_once(dsm: &dyn Dsm, share: &str, days: u32) -> Option<String> {
    let limit = f64::from(days) * 24.0;
    let why = match snapshots::ages(dsm, share) {
        Ok(ages) => match ages.iter().filter(|a| **a >= limit).count() {
            0 => return None,
            n => format!(
                "{n} snapshots are older than {days} days, and DSM would delete them. Raise \
                 snapshots.retain_days"
            ),
        },
        Err(e) => format!(
            "whether there are snapshots that DSM would delete is not known ({e}). Set a \
             retention in Snapshot Replication"
        ),
    };
    Some(format!("{why}, or use --accept-snapshot-rotation"))
}

/// Why the lock of `s` should go, `Err` why that cannot be told yet. DSM not listing the feature
/// is not enough: a working lock protects the snapshots from an attacker.
fn lock_does_harm(ctx: &Ctx, args: &Args, s: &ShareSnapshots) -> Result<Option<String>, String> {
    let unlisted = "immutable lock on, and DSM does not list support for it";
    if !s.locked || s.lock_supported {
        return Ok(None);
    }
    if args.only.contains(&Change::SnapshotLock) {
        return Ok(Some(unlisted.into()));
    }
    let max = f64::from(ctx.config.snapshots.max_age_hours);
    match (s.schedule_enabled, s.newest_scheduled_hours) {
        (Some(true), Some(h)) if h > max => Ok(Some(format!(
            "{unlisted}; the newest scheduled snapshot is {h} hours old"
        ))),
        (Some(true), None) => Err(format!(
            "{unlisted}, and there is no scheduled snapshot yet. If the schedule is older than a \
             day, turn the lock off with --only snapshot-lock"
        )),
        _ => Ok(None),
    }
}

pub fn plan(ctx: &Ctx, args: &Args, plan: &mut Plan) {
    let (lock, schedule) = (
        args.wants(Change::SnapshotLock),
        args.wants(Change::Snapshots),
    );
    if !lock && !schedule {
        return;
    }
    let dsm = &*ctx.dsm;
    let config = &ctx.config.snapshots;
    let kind = if schedule {
        Change::Snapshots
    } else {
        Change::SnapshotLock
    };
    let shares = match snapshots::load(dsm, &config.shares) {
        Ok(s) => s,
        Err(e) => {
            if !not_installed(&e) {
                plan.refuse(kind, "", e);
            }
            return;
        }
    };
    let mut evidence = Evidence {
        ctx,
        accepted: args.accept_snapshot_rotation,
        answer: None,
    };
    for s in shares {
        if let Some(e) = &s.unreadable {
            plan.refuse(kind, &s.share, e);
            continue;
        }
        let harm = match lock_does_harm(ctx, args, &s) {
            _ if !lock => None,
            Ok(h) => h,
            Err(e) => {
                plan.refuse(Change::SnapshotLock, &s.share, e);
                None
            }
        };
        let needs_schedule = schedule && s.schedule_enabled.is_none();
        if harm.is_none() && !needs_schedule {
            continue;
        }
        let retention = retention(dsm, &s.share);
        let deletes = matches!(retention, Retention::Set | Retention::Unknown(_));
        let mut doubtful = s.locked && !s.lock_supported;
        if let Some(why) = harm {
            // Once the lock is off, the retention deletes again.
            let allowed = if deletes {
                evidence.allows_deletion(plan)
            } else {
                Ok(())
            };
            match allowed {
                Ok(()) => {
                    plan.steps.push(unlock(&s.share, why));
                    doubtful = false;
                }
                Err(e) => plan.refuse(Change::SnapshotLock, &s.share, e),
            }
        }
        if !needs_schedule {
            continue;
        }
        // New snapshots push old ones out of an existing retention.
        if deletes && let Err(e) = evidence.allows_deletion(plan) {
            plan.refuse(Change::Snapshots, &s.share, e);
            continue;
        }
        plan.steps.push(schedule_step(ctx, &s.share, doubtful));
        match retention {
            Retention::None(current) => {
                let allowed = match deletes_at_once(dsm, &s.share, config.retain_days) {
                    Some(why) if !args.accept_snapshot_rotation => Err(why),
                    _ => evidence.allows_deletion(plan),
                };
                match allowed {
                    Ok(()) => plan
                        .steps
                        .push(retain(&s.share, current, config.retain_days)),
                    Err(e) => plan.refuse(Change::Snapshots, format!("{} (retention)", s.share), e),
                }
            }
            Retention::Unknown(e) => {
                plan.refuse(Change::Snapshots, format!("{} (retention)", s.share), e);
            }
            Retention::Set | Retention::NotOffered => {}
        }
    }
}

fn unlock(share: &str, why: String) -> Step {
    Step {
        change: Change::SnapshotLock,
        target: share.into(),
        current: why,
        new: "off".into(),
        notes: vec![
            "without support for the lock DSM silently takes no scheduled snapshots. If this \
             model does have immutable snapshots, keep it (--skip snapshot-lock) and look for \
             another reason in Snapshot Replication"
                .into(),
        ],
        action: Action::Calls(
            vec![
                Call::write(RETENTION, "set_worm_lock")
                    .version(1)
                    .arg("name", share)
                    .arg("type", "Share")
                    .arg("worm_lock_enable", false)
                    .arg("worm_lock_day", 0),
            ],
            Check::LockOff {
                share: share.into(),
            },
        ),
    }
}

fn schedule_step(ctx: &Ctx, share: &str, doubtful_lock: bool) -> Step {
    let c = &ctx.config.snapshots;
    let today = match state::nas_time(&*ctx.dsm) {
        Ok(t) => t.strftime("%Y/%-m/%-d").to_string(),
        Err(_) => jiff::Timestamp::now().strftime("%Y/%-m/%-d").to_string(),
    };
    Step {
        change: Change::Snapshots,
        target: share.into(),
        current: "no snapshot schedule".into(),
        new: format!("every day at {:02}:{:02}", c.hour, c.minute),
        notes: if doubtful_lock {
            vec![
                "the immutable lock is on, and DSM does not list support for it on this model. \
                 Run `nasctl incident` in two days: if no snapshot was taken, turn the lock off"
                    .into(),
            ]
        } else {
            vec![]
        },
        action: Action::Calls(
            vec![
                Call::write(SNAPSHOT, "set_schedule")
                    .version(1)
                    .arg("name", share)
                    .arg("enable_snapshot_schedule", true)
                    .arg(
                        "schedule",
                        json!({
                            "date": today,
                            "date_type": 0,
                            "week_name": "0,1,2,3,4,5,6",
                            "hour": c.hour,
                            "min": c.minute,
                            "repeat": 0,
                            "repeat_hour": 0,
                            "repeat_min": 0,
                            "last_work_hour": c.hour,
                            "monthly_week": [],
                        }),
                    )
                    .arg("task_id", -1),
            ],
            Check::Scheduled {
                share: share.into(),
            },
        ),
    }
}

/// Sets the retention to what DSM returned for it.
pub fn set_retention(share: &str, current: &Value) -> Call {
    let mut call = Call::write(RETENTION, "set").version(1);
    for (key, value) in current.as_object().into_iter().flatten() {
        call = call.arg(key.as_str(), value.clone());
    }
    call.arg("name", share).arg("type", "Share")
}

fn retain(share: &str, current: Value, days: u32) -> Step {
    Step {
        change: Change::Snapshots,
        target: format!("{share} (retention)"),
        current: "snapshots are kept forever".into(),
        new: format!("snapshots are kept for {days} days"),
        notes: vec![format!(
            "DSM then deletes snapshots older than {days} days, also ones that exist already"
        )],
        action: Action::Calls(
            vec![
                set_retention(share, &current)
                    .arg("policyType", BY_DAYS)
                    .arg("retainDay", days),
            ],
            Check::Retention {
                share: share.into(),
                days,
                before: current,
            },
        ),
    }
}
