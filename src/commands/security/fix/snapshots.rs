//! Snapshot changes. The one rule that matters here: nothing may let DSM delete old snapshots
//! while the files are, or may already be, encrypted. Those snapshots are the way back.
use super::Args;
use super::plan::{Action, Change, Check, Plan, Step};
use crate::commands::security::ransom_scan;
use crate::commands::security::{audit::SCAN_TIMEOUT, state};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::model::snapshots::{self, has_retention};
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
        Err(e) if e.is_unsupported() => Retention::NotOffered,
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
            if !e.is_unsupported() {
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
        let stuck = s.locked && !s.lock_supported;
        let needs_schedule = schedule && s.schedule_enabled.is_none();
        if !stuck && !needs_schedule {
            continue;
        }
        let retention = retention(dsm, &s.share);
        let deletes = matches!(retention, Retention::Set | Retention::Unknown(_));
        let mut unlocked = !stuck;
        if stuck && lock {
            // Once the lock is off, the retention deletes again.
            let allowed = if deletes {
                evidence.allows_deletion(plan)
            } else {
                Ok(())
            };
            match allowed {
                Ok(()) => {
                    plan.steps.push(unlock(&s.share));
                    unlocked = true;
                }
                Err(e) => plan.refuse(Change::SnapshotLock, &s.share, e),
            }
        }
        if !needs_schedule {
            continue;
        }
        if !unlocked {
            plan.refuse(
                Change::Snapshots,
                &s.share,
                "the unsupported lock has to go first; with it DSM takes no scheduled snapshots",
            );
            continue;
        }
        // New snapshots push old ones out of an existing retention.
        if deletes && let Err(e) = evidence.allows_deletion(plan) {
            plan.refuse(Change::Snapshots, &s.share, e);
            continue;
        }
        plan.steps.push(schedule_step(ctx, &s.share));
        match retention {
            Retention::None(current) => match evidence.allows_deletion(plan) {
                Ok(()) => plan
                    .steps
                    .push(retain(&s.share, &current, config.retain_days)),
                Err(e) => plan.refuse(Change::Snapshots, format!("{} (retention)", s.share), e),
            },
            Retention::Unknown(e) => {
                plan.refuse(Change::Snapshots, format!("{} (retention)", s.share), e);
            }
            Retention::Set | Retention::NotOffered => {}
        }
    }
}

fn unlock(share: &str) -> Step {
    Step {
        change: Change::SnapshotLock,
        target: share.into(),
        current: "immutable lock on, not supported by this model".into(),
        new: "off".into(),
        notes: vec!["DSM takes scheduled snapshots again".into()],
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

fn schedule_step(ctx: &Ctx, share: &str) -> Step {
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
        notes: vec![],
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

fn retain(share: &str, current: &Value, days: u32) -> Step {
    let mut call = Call::write(RETENTION, "set").version(1);
    for (key, value) in current.as_object().into_iter().flatten() {
        call = call.arg(key.as_str(), value.clone());
    }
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
                call.arg("name", share)
                    .arg("type", "Share")
                    .arg("policyType", BY_DAYS)
                    .arg("retainDay", days),
            ],
            Check::Retention {
                share: share.into(),
                days,
            },
        ),
    }
}
