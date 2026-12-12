//! The read-only audit: a list of judged items. Whatever cannot be read becomes `skip` with the
//! reason, never `pass`, and the command then ends with 1 as after a failure.
pub mod deep;
mod network;
mod settings;

use super::address::Connect;
use super::{ransom_scan, signins, state};
use crate::config::parse_network;
use crate::context::Ctx;
use crate::dsm::Dsm;
use crate::error::{Error, Result};
use crate::model::version::DsmVersion;
use crate::outcome::safe;
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    /// Worth knowing, but nothing to do and nothing left unchecked.
    Info,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Item {
    pub id: String,
    pub status: Status,
    /// What was found, or why the check was skipped. Contains text from the NAS.
    pub found: String,
    /// What to do about it.
    pub action: Option<String>,
}

impl Item {
    fn new(id: impl Into<String>, status: Status, found: impl ToString) -> Self {
        Item {
            id: id.into(),
            status,
            found: found.to_string(),
            action: None,
        }
    }
    pub fn pass(id: impl Into<String>, found: impl ToString) -> Self {
        Self::new(id, Status::Pass, found)
    }
    pub fn info(id: impl Into<String>, found: impl ToString) -> Self {
        Self::new(id, Status::Info, found)
    }
    pub fn skip(id: impl Into<String>, reason: impl ToString) -> Self {
        Self::new(id, Status::Skip, reason)
    }
    pub fn warn(id: impl Into<String>, found: impl ToString, action: impl Into<String>) -> Self {
        Item {
            action: Some(action.into()),
            ..Self::new(id, Status::Warn, found)
        }
    }
    pub fn fail(id: impl Into<String>, found: impl ToString, action: impl Into<String>) -> Self {
        Item {
            action: Some(action.into()),
            ..Self::new(id, Status::Fail, found)
        }
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub hours: u32,
    pub failed_threshold: u64,
    pub probe: bool,
    pub scan: bool,
    pub deep: bool,
    /// Shares whose schedule was created or repaired a moment ago: their next snapshot is due.
    pub fresh_schedules: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            hours: 24,
            failed_threshold: 20,
            probe: false,
            scan: false,
            deep: false,
            fresh_schedules: vec![],
        }
    }
}

pub const SCAN_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// `Err` only for a wrong configuration or when there is no working session.
pub fn run(ctx: &Ctx, options: &Options, connect: Connect) -> Result<Vec<Item>> {
    let dsm = &*ctx.dsm;
    for n in &ctx.config.nas.allowed_networks {
        parse_network(n)?;
    }
    for n in &ctx.config.incident.ioc_ips {
        parse_network(n)?;
    }
    let version = match DsmVersion::load(dsm) {
        Err(e) if no_session(dsm, &e) => return Err(e),
        v => v,
    };
    let own = state::own_addresses(dsm).map_err(|e| e.to_string());
    let users = state::users(dsm);
    let mut items = vec![settings::dsm(&version), settings::updates(dsm)];
    items.extend(settings::packages(dsm, &version));
    items.push(network::firewall(dsm, &own));
    items.extend(network::remote_access(dsm));
    items.extend(network::log(
        signins::load(dsm, options.hours),
        &ctx.config,
        options,
    ));
    items.push(settings::autoblock(dsm));
    items.push(settings::smb(dsm));
    items.push(settings::admin(&users));
    items.extend(settings::snapshots(
        dsm,
        &ctx.config.snapshots,
        &options.fresh_schedules,
    ));
    if options.probe {
        items.extend(network::probe(ctx, &own, connect));
    }
    if options.scan {
        items.push(match ransom_scan::scan(dsm, SCAN_TIMEOUT) {
            Ok(s) => scan_item(&s),
            Err(e) => Item::skip("ransomware", e),
        });
    }
    if options.deep {
        let names = users
            .ok()
            .map(|u| u.into_iter().map(|u| u.name).collect::<Vec<_>>());
        let account = dsm.session().map(|s| s.account).unwrap_or_default();
        items.extend(deep::run(
            ctx,
            &deep::Known {
                dsm_users: names.as_deref(),
                account: &account,
            },
        ));
    }
    Ok(items)
}

pub fn scan_item(scan: &ransom_scan::Scan) -> Item {
    const ID: &str = "ransomware";
    if scan.count > 0 {
        Item::fail(
            ID,
            scan.describe(),
            "do not switch the NAS off; run `nasctl incident contain` and read docs/incident.md",
        )
    } else if scan.clean() {
        Item::pass(ID, scan.describe())
    } else {
        Item::skip(ID, scan.describe())
    }
}

/// Every further call would fail in the same way.
pub fn no_session(dsm: &dyn Dsm, e: &Error) -> bool {
    match e {
        Error::Unreachable(_)
        | Error::SignIn(_)
        | Error::AutoBlocked
        | Error::CertificateChanged { .. } => true,
        // May also be about one step only: a root script needs `deploy.stage_dir`, and the
        // password once more although a kept session works without it.
        Error::NeedInput { .. } | Error::Usage(_) | Error::Declined => dsm.session().is_err(),
        _ => false,
    }
}

/// Something is wrong, or nobody knows whether it is.
pub fn needs_attention(items: &[Item]) -> bool {
    items
        .iter()
        .any(|i| matches!(i.status, Status::Fail | Status::Skip))
}

pub fn render(items: &[Item]) -> String {
    let mut out = String::new();
    for i in items {
        let status = match i.status {
            Status::Pass => "pass",
            Status::Info => "info",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "skip",
        };
        out += &format!("{status}  {}: {}\n", safe(&i.id), safe(&i.found));
        if let Some(a) = &i.action {
            out += &format!("      -> {}\n", safe(a));
        }
    }
    let count = |s| items.iter().filter(|i| i.status == s).count();
    out + &format!(
        "\n{} failed, {} warnings, {} passed, {} skipped\n",
        count(Status::Fail),
        count(Status::Warn),
        count(Status::Pass),
        count(Status::Skip)
    )
}

#[cfg(test)]
pub mod tests;
