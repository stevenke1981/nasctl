//! `nasctl pkg list|start|stop|install|uninstall|default-volume`.
//!
//! DSM often answers success before a package has changed state, so every command reads the
//! package list again and reports what it finds.
mod install;
#[cfg(test)]
mod tests;
mod uninstall;

use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::model::packages::{self, Package};
use crate::outcome::{Outcome, safe, table};
use serde_json::json;
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// List installed packages
    List,
    /// Start a package
    Start { id: String },
    /// Stop a package
    Stop { id: String },
    /// Install a package from Synology's package source
    Install {
        /// Package id, e.g. `Docker`
        name: String,
        /// Install on this volume, e.g. /volume1 (default: DSM's default volume)
        #[arg(long)]
        volume: Option<String>,
    },
    /// Uninstall a package; its data stays unless --remove-data is given
    Uninstall {
        id: String,
        /// Also delete the package's data (cannot be undone)
        #[arg(long)]
        remove_data: bool,
    },
    /// Show or set the volume packages are installed on by default
    DefaultVolume {
        /// Volume path such as /volume1; without it the current one is shown
        volume: Option<String>,
    },
}

#[cfg(not(test))]
const POLL: Duration = Duration::from_secs(1);
#[cfg(test)]
const POLL: Duration = Duration::from_millis(1);
const TRIES: u32 = 20;

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.action {
        Action::List => list(ctx),
        Action::Start { id } => start(ctx, id),
        Action::Stop { id } => stop(ctx, id),
        Action::Install { name, volume } => install::install(ctx, name, volume.as_deref()),
        Action::Uninstall { id, remove_data } => uninstall::uninstall(ctx, id, *remove_data),
        Action::DefaultVolume { volume } => install::default_volume_command(ctx, volume.as_deref()),
    }
}

/// An installed package by id; a name that is spelled differently in case is accepted too.
fn find<'a>(list: &'a [Package], id: &str) -> Result<&'a Package> {
    let id = id.trim();
    list.iter()
        .find(|p| p.id == id)
        .or_else(|| list.iter().find(|p| p.id.eq_ignore_ascii_case(id)))
        .ok_or_else(|| {
            Error::Usage(format!(
                "no installed package {:?}; see `nasctl pkg list`",
                safe(id)
            ))
        })
}

/// Reads the package list until `done` is satisfied; returns whether it was, and the last state.
fn wait_for(
    ctx: &Ctx,
    id: &str,
    done: impl Fn(Option<&Package>) -> bool,
) -> Result<(bool, Option<Package>)> {
    let mut last = None;
    for attempt in 0..TRIES {
        let all = packages::load(ctx.dsm.as_ref())?;
        last = all.iter().find(|p| p.id == id).cloned();
        if done(last.as_ref()) {
            return Ok((true, last));
        }
        if attempt + 1 < TRIES {
            std::thread::sleep(POLL);
        }
    }
    Ok((false, last))
}

fn list(ctx: &Ctx) -> Result<Outcome> {
    let all = packages::load(ctx.dsm.as_ref())?;
    let mut rows = vec![
        ["ID", "NAME", "VERSION", "STATUS", "CAN STOP"]
            .map(String::from)
            .to_vec(),
    ];
    rows.extend(all.iter().map(|p| {
        vec![
            p.id.clone(),
            p.name.clone(),
            p.version.clone(),
            if p.status.is_empty() {
                "?".into()
            } else {
                p.status.clone()
            },
            match p.startable {
                Some(true) => "yes".into(),
                Some(false) => "no (part of DSM)".into(),
                None => "?".into(),
            },
        ]
    }));
    Ok(Outcome::new(json!({"packages": all}), table(&rows)))
}

fn start(ctx: &Ctx, id: &str) -> Result<Outcome> {
    let all = packages::load(ctx.dsm.as_ref())?;
    let p = find(&all, id)?;
    if p.startable == Some(false) {
        return Err(Error::failed(format!(
            "{} is part of DSM and cannot be started or stopped",
            safe(&p.id)
        )));
    }
    if p.running() {
        return Ok(Outcome::new(
            json!({"id": p.id, "changed": false, "status": p.status}),
            format!("{} is already running; nothing was sent.\n", safe(&p.id)),
        ));
    }
    let id = p.id.clone();
    ctx.dsm.call(
        &Call::write("SYNO.Core.Package.Control", "start")
            .version(1)
            .arg("id", id.clone()),
    )?;
    let (ok, now) = wait_for(ctx, &id, |p| p.is_some_and(Package::running))?;
    let status = now.map_or("not found".to_string(), |p| p.status);
    if !ok {
        return Err(Error::failed(format!(
            "DSM accepted the start request, but {} is {status:?} afterwards",
            safe(&id)
        )));
    }
    Ok(Outcome::new(
        json!({"id": id, "changed": true, "status": status}),
        format!("{} is running (read back from DSM).\n", safe(&id)),
    ))
}

fn stop(ctx: &Ctx, id: &str) -> Result<Outcome> {
    let all = packages::load(ctx.dsm.as_ref())?;
    let p = find(&all, id)?;
    match p.startable {
        Some(true) => {}
        Some(false) => {
            return Err(Error::failed(format!(
                "{} is part of DSM and cannot be stopped",
                safe(&p.id)
            )));
        }
        None => {
            return Err(Error::failed(format!(
                "DSM does not say whether {} can be stopped; not stopping it",
                safe(&p.id)
            )));
        }
    }
    if !p.running() && !p.status.is_empty() {
        return Ok(Outcome::new(
            json!({"id": p.id, "changed": false, "status": p.status}),
            format!(
                "{} is not running ({}); nothing was sent.\n",
                safe(&p.id),
                safe(&p.status)
            ),
        ));
    }
    let id = p.id.clone();
    ctx.confirm(&format!(
        "Stop {}? Whatever uses it stops working until it is started again.",
        safe(&id)
    ))?;
    ctx.dsm.call(
        &Call::write("SYNO.Core.Package.Control", "stop")
            .version(1)
            .arg("id", id.clone()),
    )?;
    let (ok, now) = wait_for(ctx, &id, |p| {
        p.is_some_and(|p| !p.running() && !p.status.is_empty())
    })?;
    let status = now.map_or("not found".to_string(), |p| p.status);
    if !ok {
        return Err(Error::failed(format!(
            "DSM accepted the stop request, but {} is {status:?} afterwards",
            safe(&id)
        )));
    }
    Ok(Outcome::new(
        json!({"id": id, "changed": true, "status": status}),
        format!("{} is stopped (read back from DSM).\n", safe(&id)),
    ))
}
