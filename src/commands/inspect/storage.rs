//! `nasctl storage`: per pool, who is a member, what is missing and what to do about it.
use super::disk_check;
use super::finding::{Level, verdict};
use super::raid::{self, PoolReport};
use super::states;
use crate::context::Ctx;
use crate::error::Result;
use crate::model::storage::Storage;
use crate::outcome::{Outcome, safe};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    Ok(report(&Storage::load(ctx.dsm.as_ref())?))
}

fn pool_text(p: &PoolReport) -> String {
    let mut t = format!(
        "{}  {}  status {}  [{}]\n",
        safe(&p.id),
        if p.kind.is_empty() {
            "unknown RAID type".to_string()
        } else {
            safe(&p.kind)
        },
        if p.status.is_empty() {
            "not reported".to_string()
        } else {
            safe(&p.status)
        },
        p.level.label()
    );
    for r in &p.raids {
        let slots: Vec<String> = r
            .members
            .iter()
            .map(|m| {
                let slot = m.slot.map_or("?".to_string(), |s| s.to_string());
                format!("{} (position {slot}, {})", safe(&m.bay), safe(&m.status))
            })
            .collect();
        t += &format!(
            "  array {}: {} of {} designed members normal; members: {}\n",
            safe(&r.path),
            r.healthy,
            r.designed,
            if slots.is_empty() {
                "not listed".to_string()
            } else {
                slots.join(", ")
            }
        );
    }
    if !p.volumes.is_empty() {
        t += &format!("  volumes: {}\n", safe(&p.volumes.join(", ")));
    }
    for d in &p.disk_problems {
        t += &format!("  disk problem: {}\n", safe(d));
    }
    t += &format!("  what it means: {}\n", safe(&p.explanation));
    t += &format!("  next step: {}\n", p.next_step);
    t
}

pub fn report(s: &Storage) -> Outcome {
    let pools = raid::analyze(s);
    let mut level = pools.iter().map(|p| p.level).min().unwrap_or(Level::Ok);
    let mut text = String::new();
    let mut volumes_without_pool = Vec::new();
    for v in s
        .volumes
        .iter()
        .filter(|v| !pools.iter().any(|p| p.id == v.pool))
    {
        let l = states::classify(&v.status);
        level = level.min(l);
        volumes_without_pool.push(json!({"id": v.id, "status": v.status, "level": l}));
    }
    let mut unused = Vec::new();
    for d in s.disks.iter().filter(|d| d.pool.is_empty()) {
        let a = disk_check::assess(d);
        level = level.min(a.level);
        unused.push(
            json!({"id": d.id, "name": d.name, "model": d.model, "level": a.level,
                           "facts": a.facts, "problems": a.problems}),
        );
    }
    if s.pools.is_empty() && s.disks.is_empty() {
        // An empty answer is not a NAS without storage.
        level = Level::Unreadable;
        text += "DSM reported no pools and no disks. That is not normal; nothing is known about the storage.\n";
    } else if s.pools.is_empty() {
        text += "No storage pool exists; the disks below are not in use.\n";
    }
    let mut sorted: Vec<&PoolReport> = pools.iter().collect();
    sorted.sort_by_key(|p| p.level);
    for p in sorted {
        text += &pool_text(p);
        text.push('\n');
    }
    for v in &volumes_without_pool {
        text += &format!(
            "volume {} (no pool found for it): status {}\n",
            safe(v["id"].as_str().unwrap_or("")),
            safe(v["status"].as_str().unwrap_or("not reported"))
        );
    }
    for d in s.disks.iter().filter(|d| d.pool.is_empty()) {
        let a = disk_check::assess(d);
        text += &format!(
            "disk {} ({}): not used by any pool; {}{}\n",
            safe(&d.name),
            safe(&d.model),
            a.facts,
            if a.problems.is_empty() {
                String::new()
            } else {
                format!(" [{}]", safe(&a.problems.join("; ")))
            }
        );
    }
    text = format!("{}\n\n{text}", verdict(level));
    Outcome::new(
        json!({"level": level, "verdict": verdict(level), "pools": pools,
               "volumes_without_pool": volumes_without_pool, "unused_disks": unused}),
        text,
    )
    .with_exit(level.exit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    fn dsm(pool_status: &str, members: serde_json::Value) -> FakeDsm {
        FakeDsm::new().on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            json!({"storagePools": [{"id": "pool_1", "status": pool_status, "device_type": "raid_5",
                "raids": [{"raidPath": "/dev/md2", "designedDiskCount": 3, "devices": members}]}],
                "volumes": [{"id": "volume_1", "status": "normal", "pool_path": "pool_1"}],
                "disks": [{"id": "sata1", "longName": "Drive 1", "status": "normal",
                           "smart_status": "normal", "temp": 30, "unc": 0, "used_by": "pool_1",
                           "serial": "SN-SECRET"}]}),
        )
    }

    #[test]
    fn a_degraded_pool_says_what_is_missing_and_exits_1() {
        let d = dsm(
            "degrade",
            json!([{"id": "sata1", "slot": 0, "status": "normal"},
                   {"id": "sata3", "slot": 2, "status": "normal"}]),
        );
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.starts_with("PROBLEM"), "{}", o.text);
        assert!(o.text.contains("array position(s) 1 empty"), "{}", o.text);
        assert_eq!(o.data["pools"][0]["margin"]["disks"], 0);
        assert!(!o.text.contains("SN-SECRET") && !o.data.to_string().contains("SN-SECRET"));
        assert!(d.writes().is_empty());
    }

    #[test]
    fn a_complete_pool_is_ok() {
        let d = dsm(
            "normal",
            json!([{"id": "sata1", "slot": 0, "status": "normal"},
                   {"id": "sata2", "slot": 1, "status": "normal"},
                   {"id": "sata3", "slot": 2, "status": "normal"}]),
        );
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert_eq!(o.data["level"], "ok");
    }

    #[test]
    fn an_empty_answer_is_not_good_news() {
        let o = report(&Storage::default());
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["level"], "unreadable");
        let o = run(&FakeDsm::new().ctx(), &Args {});
        assert!(o.is_err());
    }

    #[test]
    fn names_from_the_nas_cannot_move_the_cursor() {
        let s =
            Storage::parse(&json!({"storagePools": [{"id": "pool\u{1b}[2J", "status": "normal"}]}));
        assert!(!report(&s).text.contains('\u{1b}'));
    }
}
