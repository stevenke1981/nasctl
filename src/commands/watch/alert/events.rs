//! Events: what changed since the last run. Each needs a baseline from that run.
use super::clock::parse_uptime;
use super::finding::{Finding, Level};
use super::state::DiskState;
use crate::dsm::{Call, Dsm};
use crate::model::storage::Disk;
use crate::model::text;
use serde_json::Value;
use std::collections::BTreeMap;

/// The uptime and the clock of a NAS differ by a few seconds from run to run.
const BOOT_TOLERANCE: i64 = 180;

/// When the NAS started, from `SYNO.Core.System info`.
pub fn boot_epoch(info: &Value, now: i64) -> Result<i64, String> {
    let shown = text(info, "up_time");
    let up =
        parse_uptime(&shown).ok_or_else(|| format!("cannot understand the uptime {shown:?}"))?;
    Ok(now - i64::try_from(up).unwrap_or(0))
}

pub fn restarted(previous_boot: Option<i64>, boot: i64) -> bool {
    previous_boot.is_some_and(|p| boot > p + BOOT_TOLERANCE)
}

pub fn restart_event(name: &str, boot: i64, now: i64) -> Finding {
    Finding::event(
        "uptime",
        Level::Warning,
        "nas_restarted",
        name,
        format!(
            "{name} restarted since the last run; it has been up for {} minutes",
            (now - boot) / 60
        ),
    )
}

/// Disks of the last run that are not listed now.
pub fn disks_gone(previous: &BTreeMap<String, DiskState>, now: &[Disk]) -> Vec<Finding> {
    previous
        .iter()
        .filter(|(id, _)| !now.iter().any(|d| &d.id == *id))
        .map(|(id, d)| {
            let name = if d.name.is_empty() { id } else { &d.name };
            Finding::event(
                "storage",
                Level::Critical,
                "disk_gone",
                name,
                format!("{name} ({id}) was there at the last run and is gone"),
            )
        })
        .collect()
}

fn normalised(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The raw value of the SMART attribute *named* Power Cycles / Power_Cycle_Count. The attribute
/// id is not used: it differs between drive makers and NVMe has none.
pub fn power_cycles(v: &Value) -> Option<u64> {
    const NAMES: [&str; 5] = [
        "name",
        "attr_name",
        "attrName",
        "attribute",
        "attribute_name",
    ];
    const RAW: [&str; 4] = ["raw", "raw_value", "rawValue", "raw_val"];
    match v {
        Value::Array(a) => a.iter().find_map(power_cycles),
        Value::Object(o) => {
            let named = NAMES
                .iter()
                .filter_map(|k| o.get(*k))
                .filter_map(Value::as_str)
                .any(|n| matches!(normalised(n).as_str(), "powercycles" | "powercyclecount"));
            if named {
                let raw = RAW.iter().filter_map(|k| o.get(*k)).find_map(|r| match r {
                    Value::Number(n) => n.as_u64(),
                    Value::String(s) => {
                        let digits: String =
                            s.trim().chars().take_while(char::is_ascii_digit).collect();
                        digits.parse().ok()
                    }
                    _ => None,
                });
                if raw.is_some() {
                    return raw;
                }
            }
            o.values().find_map(power_cycles)
        }
        _ => None,
    }
}

pub struct CycleRead {
    pub findings: Vec<Finding>,
    /// Count of every disk that could be read.
    pub counts: BTreeMap<String, u64>,
}

/// Reads the power-cycle count of each disk. A count that rose while the NAS did not restart
/// means that the disk lost power or was pulled. `previous` is `None` on the first run.
pub fn read_power_cycles(
    dsm: &dyn Dsm,
    disks: &[Disk],
    previous: Option<&BTreeMap<String, DiskState>>,
    nas_restarted: bool,
) -> CycleRead {
    let mut out = CycleRead {
        findings: Vec::new(),
        counts: BTreeMap::new(),
    };
    for d in disks {
        let name = if d.name.is_empty() { &d.id } else { &d.name };
        let what = format!("the power-cycle count of {name}");
        let call = Call::read("SYNO.Storage.CGI.Smart", "get_smart_info")
            .version(1)
            .arg("device", d.device.as_str());
        let count = match dsm.call(&call) {
            Ok(v) => power_cycles(&v)
                .ok_or_else(|| "the SMART data has no Power Cycles attribute".to_string()),
            Err(e) => Err(e.to_string()),
        };
        let n = match count {
            Ok(n) => n,
            Err(why) => {
                out.findings
                    .push(Finding::unreadable("smart", "smart", name, &what, why));
                continue;
            }
        };
        out.counts.insert(d.id.clone(), n);
        let before = previous
            .and_then(|p| p.get(&d.id))
            .and_then(|s| s.power_cycles);
        if let Some(b) = before.filter(|b| n > *b && !nas_restarted) {
            out.findings.push(Finding::event(
                "smart",
                Level::Warning,
                "disk_power_cycle",
                name,
                format!("{name} was powered off and on {} time(s) without a NAS restart (count {b} to {n})", n - b),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_the_attribute_by_name() {
        let v = json!({"smart": {"attrs": [
            {"name": "Raw_Read_Error_Rate", "raw": "1"},
            {"name": "Power_Cycle_Count", "raw": "42 (0 0 0)"}]}});
        assert_eq!(power_cycles(&v), Some(42));
        let v = json!([{"attr_name": "Power Cycles", "rawValue": 7}]);
        assert_eq!(power_cycles(&v), Some(7));
        assert_eq!(
            power_cycles(&json!({"name": "Power_On_Hours", "raw": 9})),
            None
        );
        assert_eq!(power_cycles(&json!({"name": "Power Cycles"})), None);
        assert_eq!(power_cycles(&Value::Null), None);
    }

    #[test]
    fn a_restart_needs_a_later_boot_time() {
        assert!(!restarted(None, 1000));
        assert!(!restarted(Some(1000), 1100));
        assert!(restarted(Some(1000), 5000));
    }
}
