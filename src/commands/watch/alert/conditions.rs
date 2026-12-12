//! Checks of things that are true now: firewall, DSM, disks, UPS, packages, snapshots.
//!
//! Every check returns findings and never fails: what cannot be read becomes an
//! `..._unreadable` finding, and the other checks go on.
use super::finding::{Finding, Level};
use crate::config::Config;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::version::DsmVersion;
use crate::model::{self, advisories, list, snapshots, storage};
use serde_json::{Value, json};

/// A boolean DSM may send as `true`, `"true"`, `"yes"` or `1`.
pub fn flag(v: &Value, key: &str) -> Option<bool> {
    match &v[key] {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Some(true),
            "false" | "no" | "off" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn firewall(dsm: &dyn Dsm) -> Vec<Finding> {
    let g = "firewall";
    let what = "the firewall setting";
    match dsm.call(&Call::read("SYNO.Core.Security.Firewall", "get").version(1)) {
        Err(e) => vec![Finding::unreadable(g, g, g, what, e)],
        Ok(v) => match flag(&v, "enable_firewall") {
            Some(true) => vec![],
            Some(false) => vec![Finding::condition(
                g,
                Level::Warning,
                "firewall_off",
                g,
                "the DSM firewall is off",
            )],
            None => vec![Finding::unreadable(
                g,
                g,
                g,
                what,
                "DSM did not say whether it is on",
            )],
        },
    }
}

/// One finding for each advisory that is not patched.
pub fn verdict_findings(version: &DsmVersion, verdicts: &[advisories::Verdict]) -> Vec<Finding> {
    let some_known = verdicts
        .iter()
        .any(|v| v.state != advisories::State::Unknown);
    let g = "dsm";
    let mut out = Vec::new();
    for v in verdicts {
        let fix = v
            .fixed_in
            .as_deref()
            .map(|f| format!("; install {f}"))
            .unwrap_or_default();
        let (level, code, text) = match v.state {
            advisories::State::Vulnerable => (
                Level::Critical,
                "dsm_vulnerable",
                format!(
                    "DSM {version} is affected by {} and not patched{fix}",
                    v.advisory
                ),
            ),
            advisories::State::NoFix => (
                Level::Warning,
                "dsm_no_fix",
                format!(
                    "DSM {version} is affected by {} and Synology has no fix",
                    v.advisory
                ),
            ),
            // Some advisories never name a newer branch; `incident` lists them. Repeating that
            // every day would only teach people to ignore the alert.
            advisories::State::Unknown if some_known => continue,
            advisories::State::Unknown => (
                Level::Warning,
                "dsm_advisory_unknown",
                format!(
                    "{} says nothing about DSM {version}: check {}",
                    v.advisory, v.url
                ),
            ),
            advisories::State::Patched | advisories::State::NotAffected => continue,
        };
        out.push(Finding::condition(g, level, code, v.advisory, text));
    }
    out
}

/// DSM version, advisories and the version the configuration expects.
pub fn dsm_version(info: &Result<Value, Error>, config: &Config) -> Vec<Finding> {
    let g = "dsm";
    let what = "the DSM version";
    let shown = match info {
        Ok(v) => model::text(v, "firmware_ver"),
        Err(e) => return vec![Finding::unreadable(g, "dsm_version", "dsm", what, e)],
    };
    let Some(version) = DsmVersion::parse(&shown) else {
        let why = format!("cannot understand {shown:?}");
        return vec![Finding::unreadable(g, "dsm_version", "dsm", what, why)];
    };
    let mut out = verdict_findings(&version, &advisories::dsm(&version));
    let latest = config.nas.latest_dsm.trim();
    if !latest.is_empty() {
        match DsmVersion::parse(latest) {
            None => out.push(Finding::unreadable(
                g,
                "config",
                "nas.latest_dsm",
                "the configured newest DSM build",
                format!("{latest:?} is not a DSM version such as 7.4.1-90080-1"),
            )),
            Some(l) if version < l => out.push(Finding::condition(
                g,
                Level::Warning,
                "dsm_outdated",
                "dsm",
                format!("DSM {version} is older than the expected {l}"),
            )),
            Some(_) => {}
        }
    }
    out
}

/// Whether DSM offers an update (`SYNO.Core.Upgrade.Server check`).
pub fn update_offered(dsm: &dyn Dsm) -> Vec<Finding> {
    let g = "dsm_update";
    let what = "whether DSM offers an update";
    let call = Call::read("SYNO.Core.Upgrade.Server", "check").version(2);
    match dsm.call(&call) {
        Err(e) => vec![Finding::unreadable(g, "dsm_update", "dsm", what, e)],
        Ok(v) => match flag(&v["update"], "available") {
            Some(false) => vec![],
            Some(true) => {
                let name = model::text(&v["update"], "version");
                let message = if name.is_empty() {
                    "DSM offers an update".to_string()
                } else {
                    format!("DSM offers the update {name}")
                };
                vec![Finding::condition(
                    g,
                    Level::Warning,
                    "dsm_update_available",
                    "dsm",
                    message,
                )]
            }
            None => vec![Finding::unreadable(
                g,
                "dsm_update",
                "dsm",
                what,
                "the answer has no update.available",
            )],
        },
    }
}

/// How bad a state other than `normal` is.
fn severity(status: &str) -> Level {
    let s = status.to_ascii_lowercase();
    if ["crash", "fail", "degrad", "missing", "lost"]
        .iter()
        .any(|w| s.contains(w))
    {
        Level::Critical
    } else {
        Level::Warning
    }
}

fn status_finding(thing: &str, subject: &str, status: &str) -> Option<Finding> {
    let g = "storage";
    if status.is_empty() {
        let why = "DSM sent no status";
        return Some(Finding::unreadable(
            g,
            thing,
            subject,
            &format!("the state of {thing} {subject}"),
            why,
        ));
    }
    (!storage::is_normal(status)).then(|| {
        Finding::condition(
            g,
            severity(status),
            &format!("{thing}_not_normal"),
            subject,
            format!("{thing} {subject} is {status}, not normal"),
        )
    })
}

/// What the disk check saw, for the baseline.
#[derive(Debug, Default)]
pub struct DiskView {
    /// `None` when the disks could not be read.
    pub disks: Option<Vec<storage::Disk>>,
}

pub fn storage(dsm: &dyn Dsm) -> (Vec<Finding>, DiskView) {
    let g = "storage";
    let what = "the disks, pools and volumes";
    let s = match storage::Storage::load(dsm) {
        Ok(s) => s,
        Err(e) => {
            return (
                vec![Finding::unreadable(g, g, g, what, e)],
                DiskView::default(),
            );
        }
    };
    // `Storage::parse` accepts anything, so an answer of the wrong shape looks like an NAS
    // without storage. A running NAS always has at least a volume or a disk.
    if s.pools.is_empty() && s.volumes.is_empty() && s.disks.is_empty() {
        let why = "DSM listed no disks, pools or volumes";
        return (
            vec![Finding::unreadable(g, g, g, what, why)],
            DiskView::default(),
        );
    }
    let mut out = Vec::new();
    for p in &s.pools {
        out.extend(status_finding("pool", &p.id, &p.status));
    }
    for v in &s.volumes {
        out.extend(status_finding("volume", &v.id, &v.status));
    }
    for d in &s.disks {
        let name = if d.name.is_empty() { &d.id } else { &d.name };
        out.extend(status_finding("disk", name, &d.status));
        if !d.smart.is_empty() && !storage::is_normal(&d.smart) {
            out.push(Finding::condition(
                g,
                Level::Warning,
                "disk_smart",
                name,
                format!("SMART status of {name} is {}", d.smart),
            ));
        }
    }
    (
        out,
        DiskView {
            disks: Some(s.disks),
        },
    )
}

/// Words of a UPS status such as `OL CHRG` or `On Battery`.
fn ups_words(status: &str) -> Vec<String> {
    status
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

pub fn ups(dsm: &dyn Dsm) -> Vec<Finding> {
    let g = "ups";
    let what = "the UPS state";
    let v = match dsm.call(&Call::read("SYNO.Core.ExternalDevice.UPS", "get").version(1)) {
        Ok(v) => v,
        // A model without UPS support has nothing to report.
        Err(e) if e.is_unsupported() => return vec![],
        Err(e) => return vec![Finding::unreadable(g, g, g, what, e)],
    };
    let enabled = flag(&v, "enable");
    if enabled == Some(false) {
        return vec![];
    }
    let status = model::text(&v, "status");
    let words = ups_words(&status);
    let has = |w: &[&str]| words.iter().any(|x| w.contains(&x.as_str()));
    let lower = status.to_ascii_lowercase();
    if has(&["lb"]) || lower.contains("low") {
        let message = format!("the UPS battery is low ({status})");
        return vec![Finding::condition(
            g,
            Level::Critical,
            "ups_low_battery",
            g,
            message,
        )];
    }
    if has(&["ob", "onbatt", "onbattery", "discharging"]) || lower.contains("on battery") {
        let message = format!("the NAS runs on UPS battery ({status})");
        return vec![Finding::condition(
            g,
            Level::Warning,
            "ups_on_battery",
            g,
            message,
        )];
    }
    let online = has(&[
        "ol", "online", "chrg", "charging", "normal", "trim", "boost", "bypass",
    ]);
    if online {
        return vec![];
    }
    let why = if status.is_empty() {
        "DSM sent no UPS status".to_string()
    } else {
        format!("unrecognised UPS status {status:?}")
    };
    vec![Finding::unreadable(g, g, g, what, why)]
}

/// Where a package is installed: `/volume1` of `/volume1/@appstore/Name`.
fn package_volume(pkg: &Value) -> Option<String> {
    let info = &pkg["additional"]["installed_info"];
    // Which key holds it is not documented: take the first that looks like a volume path.
    [
        "volume_path",
        "install_volume",
        "installed_volume",
        "volume",
        "install_path",
        "path",
    ]
    .iter()
    .map(|k| model::text(info, k))
    .find(|p| p.starts_with('/'))
    .and_then(|p| p.split('/').nth(1).map(|v| format!("/{v}")))
}

pub fn packages(dsm: &dyn Dsm, config: &Config) -> Vec<Finding> {
    let g = "packages";
    let want = config
        .alert
        .package_volume
        .trim()
        .trim_end_matches('/')
        .to_string();
    if want.is_empty() {
        return vec![];
    }
    let want = if want.starts_with('/') {
        want
    } else {
        format!("/{want}")
    };
    let what = "where the packages are installed";
    let call = Call::read("SYNO.Core.Package", "list").version(2).arg(
        "additional",
        json!(["status", "installed_info", "startable", "install_type"]),
    );
    let v = match dsm.call(&call) {
        Ok(v) => v,
        Err(e) => return vec![Finding::unreadable(g, g, g, what, e)],
    };
    if !v["packages"].is_array() {
        return vec![Finding::unreadable(
            g,
            g,
            g,
            what,
            "DSM sent no package list",
        )];
    }
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for p in list(&v, "packages") {
        // Parts of DSM itself cannot be moved.
        if flag(&p["additional"], "startable") == Some(false) {
            continue;
        }
        let id = model::text(p, "id");
        match package_volume(p) {
            Some(vol) if vol == want => {}
            Some(vol) => out.push(Finding::condition(
                g,
                Level::Warning,
                "package_volume",
                &id,
                format!("package {id} is installed on {vol}, not on {want}"),
            )),
            None => unknown.push(id),
        }
    }
    if !unknown.is_empty() {
        let shown: Vec<_> = unknown.iter().take(5).cloned().collect();
        let why = format!(
            "DSM does not say where {} package(s) are installed: {}",
            unknown.len(),
            shown.join(", ")
        );
        out.push(Finding::unreadable(g, g, g, what, why));
    }
    out
}

pub fn snapshots(dsm: &dyn Dsm, config: &Config) -> Vec<Finding> {
    snapshot_findings(snapshots::load(dsm, &config.snapshots.shares), config)
}

pub fn snapshot_findings(
    loaded: Result<Vec<snapshots::ShareSnapshots>>,
    config: &Config,
) -> Vec<Finding> {
    let g = "snapshots";
    let what = "the snapshot schedules";
    let all = match loaded {
        Ok(a) => a,
        Err(e) if e.is_unsupported() => {
            return vec![Finding::condition(
                g,
                Level::Info,
                "snapshots_unavailable",
                g,
                "Snapshot Replication is not installed or this model has no snapshots",
            )];
        }
        Err(e) => return vec![Finding::unreadable(g, g, g, what, e)],
    };
    let max = f64::from(config.snapshots.max_age_hours);
    let mut out = Vec::new();
    for s in &all {
        let share = &s.share;
        if let Some(why) = &s.unreadable {
            out.push(Finding::unreadable(
                g,
                "snapshot",
                share,
                &format!("the snapshots of {share}"),
                why,
            ));
            continue;
        }
        let mut add = |level, code: &str, message: String| {
            out.push(Finding::condition(g, level, code, share, message));
        };
        if s.locked && !s.lock_supported {
            add(
                Level::Critical,
                "snapshot_lock_unsupported",
                format!(
                    "{share} has the snapshot lock on, which this model does not support: scheduled snapshots silently stop"
                ),
            );
        }
        match (s.schedule_enabled, s.newest_scheduled_hours) {
            (None, _) => add(
                Level::Warning,
                "snapshot_no_schedule",
                format!("{share} has no snapshot schedule"),
            ),
            (Some(false), _) => add(
                Level::Warning,
                "snapshot_off",
                format!("the snapshot schedule of {share} is off"),
            ),
            (Some(true), None) => add(
                Level::Warning,
                "snapshot_none",
                format!("{share} has a schedule but no scheduled snapshot yet"),
            ),
            (Some(true), Some(h)) if h > max => add(
                Level::Warning,
                "snapshot_stale",
                format!(
                    "the newest scheduled snapshot of {share} is {h:.0} hours old (limit {max:.0})"
                ),
            ),
            (Some(true), Some(_)) => {}
        }
    }
    out
}
