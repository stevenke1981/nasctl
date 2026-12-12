//! Items about DSM's own settings.
use super::Item;
use crate::commands::security::state::{self, User};
use crate::config::Snapshots;
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use crate::model::advisories::{self, State, Verdict};
use crate::model::snapshots::{self, ShareSnapshots};
use crate::model::text;
use crate::model::version::DsmVersion;

pub fn dsm(version: &Result<DsmVersion>) -> Item {
    const ID: &str = "dsm-version";
    let v = match version {
        Ok(v) => v,
        Err(e) => return Item::skip(ID, e),
    };
    let verdicts = advisories::dsm(v);
    let of = |states: &[State]| {
        verdicts
            .iter()
            .filter(|v| states.contains(&v.state))
            .map(name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let open = of(&[State::Vulnerable, State::NoFix]);
    let unknown = of(&[State::Unknown]);
    if !open.is_empty() {
        Item::fail(
            ID,
            format!("DSM {v} is affected by {open}"),
            "update DSM in Control Panel > Update & Restore",
        )
    } else if !advisories::knows_version(&verdicts) {
        Item::warn(
            ID,
            format!("DSM {v}: the advisories {unknown} do not say whether it is affected"),
            "compare with https://www.synology.com/en-global/security/advisory",
        )
    } else {
        let fixed = format!("DSM {v} has the fixes of {}", of(&[State::Patched]));
        if unknown.is_empty() {
            Item::pass(ID, fixed)
        } else {
            Item::info(ID, format!("{fixed}; {unknown} does not name this branch"))
        }
    }
}

/// `SA-26:21 (fixed in 7.4.1-90080-2)`
fn name(v: &Verdict) -> String {
    match (&v.fixed_in, v.state) {
        (Some(f), State::Vulnerable) => format!("{} (fixed in {f})", v.advisory),
        (_, State::NoFix) => format!("{} (no fix available)", v.advisory),
        _ => v.advisory.to_string(),
    }
}

pub fn updates(dsm: &dyn Dsm) -> Item {
    const ID: &str = "automatic-updates";
    const DO: &str = "choose to install important updates automatically in Control Panel > \
                      Update & Restore > Update Settings";
    let call = Call::read("SYNO.Core.Upgrade.Setting", "get");
    let v = match dsm.call(&call) {
        Ok(v) => v,
        Err(e) => return Item::skip(ID, e),
    };
    let kind = text(&v, "autoupdate_type");
    match state::need_flag(&v, "autoupdate_enable", &call) {
        Err(e) => Item::skip(ID, e),
        Ok(false) => Item::warn(ID, "important updates are not installed automatically", DO),
        // Only the values known to include security updates count.
        Ok(true)
            if ["security", "hotfix", "nano", "all"]
                .iter()
                .any(|k| kind.contains(k)) =>
        {
            Item::pass(ID, "updates are installed automatically")
        }
        Ok(true) if kind.is_empty() => Item::skip(
            ID,
            "automatic updates are on, but DSM does not say which ones it installs",
        ),
        Ok(true) => Item::skip(
            ID,
            format!("automatic updates are on, but their type {kind:?} is not known"),
        ),
    }
}

pub fn packages(dsm: &dyn Dsm, version: &Result<DsmVersion>) -> Vec<Item> {
    const ID: &str = "packages";
    let version = match version {
        Ok(v) => v,
        Err(e) => return vec![Item::skip(ID, format!("the DSM version is not known: {e}"))],
    };
    let installed = match state::packages(dsm) {
        Ok(p) => p,
        Err(e) => return vec![Item::skip(ID, e)],
    };
    let mut items = Vec::new();
    for p in installed {
        let verdicts = advisories::package(&p.id, &p.version, version);
        if verdicts.is_empty() {
            continue;
        }
        let state = advisories::overall(&verdicts);
        let id = format!("package-{}", p.id);
        let names: Vec<_> = verdicts
            .iter()
            .filter(|v| v.state == state)
            .map(name)
            .collect();
        let what = format!("{} {}", p.id, p.version);
        let names = names.join(", ");
        items.push(match state {
            State::Patched | State::NotAffected => continue,
            State::Unknown => Item::warn(
                id,
                format!("{what}: {names} does not say whether this version is affected"),
                "update the package in Package Center",
            ),
            State::Vulnerable | State::NoFix => {
                let action = if state == State::NoFix {
                    "stop and uninstall it; it gets no more fixes"
                } else {
                    "update it in Package Center, or stop it until then"
                };
                match p.running {
                    Some(false) => Item::warn(
                        id,
                        format!("{what} is affected by {names}, but stopped"),
                        action,
                    ),
                    Some(true) => Item::fail(
                        id,
                        format!("{what} is running and affected by {names}"),
                        action,
                    ),
                    None => Item::fail(
                        id,
                        format!("{what} is affected by {names}; whether it runs is not known"),
                        action,
                    ),
                }
            }
        });
    }
    if items.is_empty() {
        items.push(Item::pass(
            ID,
            format!(
                "none of the checked packages is affected (checked are only {})",
                advisories::tracked_packages().join(", ")
            ),
        ));
    }
    items
}

pub fn autoblock(dsm: &dyn Dsm) -> Item {
    const ID: &str = "auto-block";
    match state::autoblock(dsm) {
        Ok((true, v)) => Item::pass(
            ID,
            format!(
                "on, after {} failed sign-ins within {} minutes",
                or_unknown(text(&v, "attempts")),
                or_unknown(text(&v, "within_mins"))
            ),
        ),
        Ok((false, _)) => Item::fail(
            ID,
            "off: passwords can be guessed without limit",
            "turn it on (`nasctl incident fix --only autoblock`)",
        ),
        Err(e) => Item::skip(ID, e),
    }
}

fn or_unknown(s: String) -> String {
    if s.is_empty() { "?".into() } else { s }
}

pub fn smb(dsm: &dyn Dsm) -> Item {
    const ID: &str = "smb1";
    const DO: &str = "set the minimum SMB protocol to SMB2 (`nasctl incident fix --only smb1`)";
    match state::smb(dsm) {
        Ok(s) if s.min == 0 && s.on => Item::fail(ID, "SMB1 is allowed", DO),
        Ok(s) if s.min == 0 => Item::warn(ID, "SMB1 is allowed, but SMB is off", DO),
        Ok(s) if s.min <= 3 => Item::pass(ID, "SMB1 is not allowed"),
        Ok(s) => Item::skip(ID, format!("unknown minimum protocol {}", s.min)),
        Err(e) => Item::skip(ID, e),
    }
}

pub fn admin(users: &Result<Vec<User>>) -> Item {
    const ID: &str = "admin-account";
    const DO: &str =
        "use another administrator and disable it (`nasctl incident fix --only admin`)";
    let users = match users {
        Ok(u) => u,
        Err(e) => return Item::skip(ID, e),
    };
    match users.iter().find(|u| u.name == "admin") {
        None => Item::skip(ID, "DSM does not list the built-in account"),
        Some(u) if u.enabled() => Item::fail(ID, "the built-in account admin is enabled", DO),
        Some(u) if u.expired == "now" => Item::pass(ID, "the built-in account admin is disabled"),
        Some(u) if u.expired.is_empty() => {
            Item::skip(ID, "DSM does not say whether the account admin is enabled")
        }
        Some(u) => Item::warn(
            ID,
            format!("the built-in account admin is enabled until {}", u.expired),
            DO,
        ),
    }
}

pub fn snapshots(dsm: &dyn Dsm, config: &Snapshots, fresh: &[String]) -> Vec<Item> {
    const ID: &str = "snapshots";
    match snapshots::load(dsm, &config.shares) {
        Ok(s) if s.is_empty() => vec![Item::skip(ID, "DSM lists no shared folder")],
        Ok(s) => s.iter().map(|s| share(s, config, fresh)).collect(),
        Err(e) if e.is_unsupported() => {
            vec![Item::info(
                ID,
                "this NAS offers no snapshots of shared folders; only backups elsewhere help",
            )]
        }
        Err(e) => vec![Item::skip(ID, e)],
    }
}

fn share(s: &ShareSnapshots, config: &Snapshots, fresh: &[String]) -> Item {
    const DO: &str = "create a daily schedule (`nasctl incident fix --only snapshots`)";
    let id = format!("snapshots-{}", s.share);
    if let Some(e) = &s.unreadable {
        return Item::skip(id, e);
    }
    // DSM's list of features alone proves nothing; snapshots that do not come do.
    let late = |found: String, action: &str| {
        if s.locked && !s.lock_supported {
            Item::fail(
                id.clone(),
                format!(
                    "{found}; the immutable lock is on, and DSM does not list support for it on \
                     this model. Without support DSM silently takes no scheduled snapshots"
                ),
                "if this model has no immutable snapshots, turn the lock off (`nasctl incident \
                 fix --only snapshot-lock`)",
            )
        } else {
            Item::fail(id.clone(), found, action)
        }
    };
    match (s.schedule_enabled, s.newest_scheduled_hours) {
        (None, _) => Item::fail(id, "no snapshot schedule", DO),
        (Some(false), _) => Item::fail(
            id,
            "the snapshot schedule is off",
            "turn it on in Snapshot Replication",
        ),
        (Some(true), Some(h)) if h <= f64::from(config.max_age_hours) => {
            Item::pass(id, format!("newest scheduled snapshot is {h} hours old"))
        }
        (Some(true), _) if fresh.contains(&s.share) => Item::warn(
            id,
            "scheduled just now; the first snapshot is still to come",
            "run the audit again tomorrow",
        ),
        (Some(true), Some(h)) => late(
            format!(
                "newest scheduled snapshot is {h} hours old, more than {}",
                config.max_age_hours
            ),
            "look for errors in Snapshot Replication and check the free space",
        ),
        (Some(true), None) => late(
            "the schedule has not taken any snapshot".into(),
            "look for errors in Snapshot Replication",
        ),
    }
}
