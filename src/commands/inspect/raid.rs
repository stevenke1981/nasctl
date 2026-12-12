//! Reads a pool like a RAID array: who is a member, who is missing, how many more disks may fail.
//!
//! Advice here never suggests anything that can destroy data without saying that a backup comes
//! first: no "create", no "initialize", no re-adding of disks.
use super::disk_check;
use super::finding::Level;
use super::states;
use crate::model::storage::{Disk, Pool, Raid, Storage};
use serde::Serialize;

/// How many more disks can fail before the data is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Margin {
    /// This many more disks may fail. `certain` is false when it depends on which ones (RAID 10).
    Spare { disks: u64, certain: bool },
    /// More disks are gone than this kind of array can lose.
    Exceeded,
    /// The RAID type is not known to nasctl, or DSM did not say enough.
    Unknown,
}

fn combine(a: Margin, b: Margin) -> Margin {
    use Margin::*;
    match (a, b) {
        (Exceeded, _) | (_, Exceeded) => Exceeded,
        (Unknown, _) | (_, Unknown) => Unknown,
        (
            Spare {
                disks: x,
                certain: cx,
            },
            Spare {
                disks: y,
                certain: cy,
            },
        ) => {
            if x != y {
                if x < y { a } else { b }
            } else {
                Spare {
                    disks: x,
                    certain: cx && cy,
                }
            }
        }
    }
}

/// Disks an array of `designed` members can lose, and whether that holds for any combination.
/// Unknown kinds give `None` and stay unknown.
fn tolerance(kind: &str, designed: u64) -> Option<(u64, bool)> {
    match kind.trim().to_lowercase().as_str() {
        "raid_5" | "raid_f1" | "shr_with_1_disk_protect" => Some((1, true)),
        "raid_6" | "shr_with_2_disk_protect" => Some((2, true)),
        "raid_1" => Some((designed.saturating_sub(1), true)),
        "raid_0" | "basic" | "raid_linear" | "jbod" | "shr_without_disk_protect" => Some((0, true)),
        // One failure is safe; a second is survivable only when it is in another mirror pair.
        "raid_10" => Some((1, false)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MemberView {
    pub disk: String,
    /// The bay name, e.g. `Drive 2`.
    pub bay: String,
    /// Position in the array, not the bay.
    pub slot: Option<u64>,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RaidReport {
    pub path: String,
    pub designed: u64,
    pub members: Vec<MemberView>,
    /// Members that are there and report `normal`.
    pub healthy: u64,
    /// Positions of `designed` that no member has; `None` when DSM sent no slot numbers.
    pub missing_slots: Option<Vec<u64>>,
    /// Designed minus present: members DSM does not list at all.
    pub missing: u64,
    pub margin: Margin,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PoolReport {
    pub id: String,
    pub kind: String,
    pub status: String,
    /// False for `reuse_N`: an array found on the disks, not a pool DSM has set up.
    pub configured: bool,
    pub level: Level,
    pub margin: Margin,
    pub raids: Vec<RaidReport>,
    pub volumes: Vec<String>,
    /// Members whose own disk reports trouble.
    pub disk_problems: Vec<String>,
    pub explanation: String,
    pub next_step: String,
}

const DO_NOT_TOUCH: &str = "Do not initialize or format disks, create a pool or volume, run Repair or add disks back until the data is safe: any of these can overwrite what is left. Stop writing to the NAS, keep every disk, including removed ones, untouched and in order, and copy off what is still readable. If the data matters, ask Synology support or a data-recovery service before changing anything.";

fn bay_name(disks: &[Disk], id: &str) -> String {
    disks
        .iter()
        .find(|d| d.id == id)
        .map_or_else(|| id.to_string(), |d| d.name.clone())
}

fn raid_report(pool: &Pool, raid: &Raid, disks: &[Disk]) -> RaidReport {
    let members: Vec<MemberView> = raid
        .members
        .iter()
        .map(|m| MemberView {
            disk: m.disk.clone(),
            bay: bay_name(disks, &m.disk),
            slot: m.slot,
            status: m.status.clone(),
        })
        .collect();
    let ok = members
        .iter()
        .filter(|m| states::classify(&m.status) == Level::Ok)
        .count() as u64;
    // DSM's own count of normal members only counts when it did not list the members at all:
    // a missing field reads as 0 and must not turn a healthy array into a failed one.
    let healthy = if members.is_empty() {
        raid.normal
    } else if raid.normal > 0 {
        ok.min(raid.normal)
    } else {
        ok
    };
    let present = if members.is_empty() {
        raid.normal
    } else {
        members.len() as u64
    };
    let missing_slots =
        (!members.is_empty() && members.iter().all(|m| m.slot.is_some())).then(|| {
            (0..raid.designed)
                .filter(|p| !members.iter().any(|m| m.slot == Some(*p)))
                .collect()
        });
    let lost = raid.designed.saturating_sub(healthy);
    let margin = match tolerance(&pool.kind, raid.designed) {
        _ if raid.designed == 0 => Margin::Unknown,
        None => Margin::Unknown,
        Some((disks, certain)) if lost <= disks => Margin::Spare {
            disks: disks - lost,
            certain,
        },
        Some((_, true)) => Margin::Exceeded,
        // RAID 10 with more than one disk lost may or may not have survived.
        Some((_, false)) => Margin::Unknown,
    };
    RaidReport {
        path: raid.path.clone(),
        designed: raid.designed,
        members,
        healthy,
        missing_slots,
        missing: raid.designed.saturating_sub(present),
        margin,
    }
}

fn lost(r: &RaidReport) -> u64 {
    r.designed.saturating_sub(r.healthy)
}

/// Pools in the order DSM listed them.
pub fn analyze(s: &Storage) -> Vec<PoolReport> {
    s.pools.iter().map(|p| pool_report(p, s)).collect()
}

fn pool_report(pool: &Pool, s: &Storage) -> PoolReport {
    let raids: Vec<RaidReport> = pool
        .raids
        .iter()
        .map(|r| raid_report(pool, r, &s.disks))
        .collect();
    let configured = !pool.id.starts_with("reuse_");
    let margin = raids
        .iter()
        .map(|r| r.margin)
        .reduce(combine)
        .unwrap_or(Margin::Unknown);
    let degraded = raids.iter().any(|r| lost(r) > 0);

    let mut level = states::classify(&pool.status);
    if degraded || margin == Margin::Exceeded {
        level = level.min(Level::Failure);
    }
    if !configured {
        level = level.min(Level::Warning);
    }

    let mut disk_problems = Vec::new();
    for member in raids.iter().flat_map(|r| &r.members) {
        if let Some(d) = s.disks.iter().find(|d| d.id == member.disk) {
            let a = disk_check::assess(d);
            if a.level != Level::Ok && a.level != Level::Note {
                disk_problems.push(format!("{}: {}", d.name, a.problems.join("; ")));
                level = level.min(a.level);
            }
        }
    }
    let volumes: Vec<String> = s
        .volumes
        .iter()
        .filter(|v| v.pool == pool.id)
        .map(|v| format!("{} ({})", v.id, v.status))
        .collect();

    let (explanation, next_step) =
        advise(pool, &raids, margin, configured, !disk_problems.is_empty());
    PoolReport {
        id: pool.id.clone(),
        kind: pool.kind.clone(),
        status: pool.status.clone(),
        configured,
        level,
        margin,
        raids,
        volumes,
        disk_problems,
        explanation,
        next_step,
    }
}

fn spare_text(m: Margin) -> String {
    match m {
        Margin::Spare {
            disks,
            certain: true,
        } => {
            format!("It can lose {disks} more disk(s) and keep its data.")
        }
        Margin::Spare {
            disks,
            certain: false,
        } => format!(
            "It can lose {disks} more disk(s) for certain; a further one is survivable only in the right mirror pair."
        ),
        Margin::Exceeded => "More disks are gone than this kind of array can lose.".into(),
        Margin::Unknown => {
            "How many disks it can lose is not known to nasctl for this RAID type.".into()
        }
    }
}

fn members_text(raids: &[RaidReport]) -> String {
    raids
        .iter()
        .map(|r| {
            let mut t = format!("{}: {} of {} members normal", r.path, r.healthy, r.designed);
            if let Some(slots) = r.missing_slots.as_ref().filter(|s| !s.is_empty()) {
                let list: Vec<String> = slots.iter().map(u64::to_string).collect();
                t += &format!(", array position(s) {} empty", list.join(", "));
            } else if r.missing > 0 {
                t += &format!(", {} member(s) not listed", r.missing);
            }
            let bad: Vec<String> = r
                .members
                .iter()
                .filter(|m| states::classify(&m.status) != Level::Ok)
                .map(|m| {
                    format!(
                        "{} is {}",
                        m.bay,
                        if m.status.is_empty() {
                            "without status"
                        } else {
                            &m.status
                        }
                    )
                })
                .collect();
            if !bad.is_empty() {
                t += &format!(" ({})", bad.join(", "));
            }
            t
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn advise(
    pool: &Pool,
    raids: &[RaidReport],
    margin: Margin,
    configured: bool,
    disk_trouble: bool,
) -> (String, String) {
    let kind = if pool.kind.is_empty() {
        "unknown RAID type"
    } else {
        &pool.kind
    };
    let detail = if raids.is_empty() {
        "DSM sent no member details.".to_string()
    } else {
        format!("{}.", members_text(raids))
    };
    let degraded = raids.iter().any(|r| lost(r) > 0);
    let status = states::classify(&pool.status);

    if !configured {
        let first = format!(
            "{} ({kind}) is an old array found on the disks, for example after a reinstall or a migration. It is not a pool that is set up now, and it may still hold data. {detail} {} Several reuse pools with one member each are different old arrays, not one array split up.",
            pool.id,
            spare_text(margin)
        );
        let next = format!(
            "Do not initialize these disks or create a new pool on them: that destroys what is on them. Back up whatever is readable first. Storage Manager may offer to assemble the array; read what it says before accepting, and ask Synology support if you are unsure. {}",
            if margin == Margin::Exceeded {
                DO_NOT_TOUCH
            } else {
                ""
            }
        );
        return (first, next.trim().to_string());
    }
    let crashed = pool.status.to_lowercase().contains("crash");
    let degrade_status = pool.status.to_lowercase().contains("degrad");
    if margin == Margin::Exceeded || crashed {
        return (
            format!(
                "{} ({kind}) status \"{}\". {detail} {}",
                pool.id,
                pool.status,
                spare_text(margin)
            ),
            DO_NOT_TOUCH.to_string(),
        );
    }
    if degraded || degrade_status {
        return (
            format!(
                "{} ({kind}) is degraded: {detail} {}",
                pool.id,
                spare_text(margin)
            ),
            "Back up the important data now, while the remaining disks still work. Only after that replace the failed disk (Storage Manager, Repair): a rebuild reads every remaining disk and is when a second failure usually shows up, and a failure beyond the margin above loses the pool. Do not remove a disk that is still listed as normal.".into(),
        );
    }
    if status == Level::Failure {
        return (
            format!("{} ({kind}) status \"{}\". {detail}", pool.id, pool.status),
            DO_NOT_TOUCH.to_string(),
        );
    }
    if status != Level::Ok {
        return (
            format!(
                "{} ({kind}) {}. {detail} {}",
                pool.id,
                states::explain(&pool.status),
                spare_text(margin)
            ),
            "Let it finish; do not power off or remove disks meanwhile. Redundancy may be reduced until it is done, so make sure a backup exists.".into(),
        );
    }
    let next = if disk_trouble {
        "The array itself is complete, but a member disk reports trouble (see the disk problems). Back up the data, then replace that disk through Storage Manager."
    } else {
        "Nothing to do for the pool itself. RAID keeps the NAS running when a disk fails; it is not a backup."
    };
    (
        format!(
            "{} ({kind}) is normal. {detail} {}",
            pool.id,
            spare_text(margin)
        ),
        next.to_string(),
    )
}

#[cfg(test)]
mod tests;
