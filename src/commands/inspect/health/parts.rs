//! The pieces of `health`: each turns one DSM answer into findings, and an unreadable answer
//! into an `Unreadable` finding instead of silence.
use crate::commands::inspect::beep::Beep;
use crate::commands::inspect::disk_check;
use crate::commands::inspect::finding::{Finding, Level, unreadable};
use crate::commands::inspect::raid;
use crate::commands::inspect::states;
use crate::error::Result;
use crate::model::storage::Storage;
use crate::model::system::Utilization;
use serde_json::Value;

const VOLUME_WARNING: u64 = 90;
const VOLUME_FAILURE: u64 = 95;

pub fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

pub fn storage(s: &Storage) -> Vec<Finding> {
    let mut out = Vec::new();
    if s.pools.is_empty() && s.disks.is_empty() && s.volumes.is_empty() {
        out.push(Finding::new(
            Level::Unreadable,
            "storage",
            "pools, volumes and disks",
            "DSM reported none of them; that is not normal and says nothing about their health",
        ));
    }
    for p in raid::analyze(s) {
        let more = if p.level == Level::Ok {
            ""
        } else {
            " Run `nasctl storage` for what to do next."
        };
        out.push(Finding::new(
            p.level,
            "pool",
            p.id.clone(),
            format!("{}{more}", p.explanation),
        ));
    }
    for v in &s.volumes {
        let mut level = states::classify(&v.status);
        let mut detail = if v.status.is_empty() {
            "status not reported".to_string()
        } else {
            format!("status {}", v.status)
        };
        if let (Some(total), Some(used)) = (v.total.filter(|t| *t > 0), v.used) {
            let pct = used.saturating_mul(100) / total;
            detail += &format!(", {pct}% used ({} of {})", gib(used), gib(total));
            if pct >= VOLUME_FAILURE {
                level = level.min(Level::Failure);
            } else if pct >= VOLUME_WARNING {
                level = level.min(Level::Warning);
            }
        } else if level == Level::Ok {
            detail += ", size not reported";
        }
        out.push(Finding::new(level, "volume", v.id.clone(), detail));
    }
    for d in &s.disks {
        let a = disk_check::assess(d);
        let mut detail = a.facts;
        if !a.problems.is_empty() {
            detail = format!("{}: {detail}", a.problems.join("; "));
        }
        let subject = if d.model.is_empty() {
            d.name.clone()
        } else {
            format!("{} ({})", d.name, d.model)
        };
        out.push(Finding::new(a.level, "disk", subject, detail));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsState {
    Low,
    OnBattery,
    /// On line, also while the battery charges (`OL CHRG`).
    Online,
    Unknown,
}

/// The one rule for the UPS state text, as DSM sends it (`OL`, `OL CHRG`, `OB DISCHRG`, `LB`,
/// `online`, `on_battery`). Used by `health` and by `alert`.
pub fn ups_state(status: &str) -> UpsState {
    let lower = status.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let has = |names: &[&str]| words.iter().any(|w| names.contains(w));
    if has(&["lb"]) || lower.contains("low") {
        UpsState::Low
    } else if has(&["ob", "onbatt", "onbattery", "discharging", "dischrg"])
        || lower.contains("battery")
    {
        UpsState::OnBattery
    } else if has(&[
        "ol", "online", "normal", "chrg", "charging", "trim", "boost",
    ]) {
        UpsState::Online
    } else {
        UpsState::Unknown
    }
}

/// `answer` is the result of `SYNO.Core.ExternalDevice.UPS get`. The field names are not
/// documented, so an answer without an `enable` flag is unreadable rather than "no UPS".
pub fn ups(answer: Result<Value>) -> Finding {
    let v = match answer {
        Ok(v) => v,
        Err(e) if e.is_unsupported() => {
            return Finding::new(Level::Note, "ups", "UPS", "this DSM has no UPS support");
        }
        Err(e) => return unreadable("ups", "UPS", &e),
    };
    let Some(enabled) = v["enable"].as_bool() else {
        return Finding::new(
            Level::Unreadable,
            "ups",
            "UPS",
            "DSM's answer does not say whether a UPS is set up",
        );
    };
    if !enabled {
        return Finding::new(
            Level::Note,
            "ups",
            "UPS",
            "none configured; a power cut stops the NAS without a clean shutdown",
        );
    }
    let status = crate::model::text(&v, "status").to_lowercase();
    let charge = crate::model::number(&v, "battery_charge");
    let charge_text = charge.map_or(String::new(), |c| format!(", battery {c}%"));
    let (level, what) = if status.is_empty() {
        (
            Level::Unreadable,
            "enabled but DSM reports no state".to_string(),
        )
    } else {
        match ups_state(&status) {
            UpsState::Low => (
                Level::Failure,
                format!("{status}: the battery is nearly empty"),
            ),
            UpsState::OnBattery => (
                Level::Warning,
                format!("{status}: running on battery, mains power is out"),
            ),
            UpsState::Online => (Level::Ok, status.clone()),
            UpsState::Unknown => (
                Level::Warning,
                format!("state \"{status}\" is not recognized"),
            ),
        }
    };
    let level = match charge {
        Some(c) if c < 50 && level == Level::Ok => Level::Warning,
        _ => level,
    };
    Finding::new(level, "ups", "UPS", format!("{what}{charge_text}"))
}

pub fn beep(answer: Result<Beep>) -> Finding {
    match answer {
        Ok(b) => Finding::new(b.level(), "beep", "buzzer", b.describe()),
        Err(e) if e.is_unsupported() => Finding::new(
            Level::Note,
            "beep",
            "buzzer",
            "this model has no buzzer control",
        ),
        Err(e) => unreadable("beep", "buzzer", &e),
    }
}

const CPU_WARNING: u64 = 90;
const MEMORY_WARNING: u64 = 90;
const SWAP_WARNING: u64 = 50;

pub fn resources(answer: Result<Utilization>) -> Vec<Finding> {
    let u = match answer {
        Ok(u) => u,
        Err(e) => return vec![unreadable("resources", "CPU, memory and swap", &e)],
    };
    let mut out = Vec::new();
    match &u.cpu {
        None => out.push(Finding::new(
            Level::Unreadable,
            "cpu",
            "CPU",
            "DSM sent no CPU figures",
        )),
        Some(c) => {
            let load = |v: Option<f64>| v.map_or("?".to_string(), |v| format!("{v:.2}"));
            let loads = format!(
                "load average {} / {} / {}",
                load(c.load_1),
                load(c.load_5),
                load(c.load_15)
            );
            match c.busy() {
                Some(b) => {
                    let l = if b >= CPU_WARNING {
                        Level::Warning
                    } else {
                        Level::Ok
                    };
                    out.push(Finding::new(l, "cpu", "CPU", format!("{b}% busy, {loads}")));
                }
                None => out.push(Finding::new(
                    Level::Unreadable,
                    "cpu",
                    "CPU",
                    format!("busy share not reported, {loads}"),
                )),
            }
        }
    }
    match &u.memory {
        None => out.push(Finding::new(
            Level::Unreadable,
            "memory",
            "memory",
            "DSM sent no memory figures",
        )),
        Some(m) => {
            let kb = |v: u64| format!("{:.0} MB", v as f64 / 1024.0);
            match (m.used_at_least_percent(), m.available_at_most(), m.total) {
                (Some(pct), Some(avail), Some(total)) => {
                    // Cache counts as available here although part of it cannot be given back,
                    // so the figures are a bound: use is at least this high.
                    let level = if pct >= MEMORY_WARNING {
                        Level::Warning
                    } else {
                        Level::Note
                    };
                    out.push(Finding::new(
                        level,
                        "memory",
                        "memory",
                        format!(
                            "at least {pct}% in use; at most {} of {} available",
                            kb(avail),
                            kb(total)
                        ),
                    ));
                }
                _ => out.push(Finding::new(
                    Level::Unreadable,
                    "memory",
                    "memory",
                    "figures incomplete",
                )),
            }
            match (m.swap_total, m.swap_used()) {
                (Some(0), _) => out.push(Finding::new(Level::Note, "memory", "swap", "no swap")),
                (Some(total), Some(used)) => {
                    let pct = used * 100 / total;
                    let level = if pct >= SWAP_WARNING {
                        Level::Warning
                    } else {
                        Level::Ok
                    };
                    out.push(Finding::new(
                        level,
                        "memory",
                        "swap",
                        format!("{pct}% used ({} of {})", kb(used), kb(total)),
                    ));
                }
                _ => out.push(Finding::new(
                    Level::Unreadable,
                    "memory",
                    "swap",
                    "figures not reported",
                )),
            }
        }
    }
    out
}
