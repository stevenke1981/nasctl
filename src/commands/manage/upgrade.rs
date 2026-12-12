use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::text;
use crate::model::version::DsmVersion;
use crate::outcome::{Outcome, safe};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use vendor::{Internet, Release, Web};

mod install;
#[cfg(test)]
mod tests;
mod vendor;

/// Without an option this only checks. The exit status is 1 when an update is available or when
/// nobody could be asked.
///
/// An update of DSM cannot be undone. Have a backup.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Ask Synology and the NAS whether there is a newer DSM (the default)
    #[arg(long, conflicts_with_all = ["download_only", "file", "install"])]
    pub check: bool,
    /// Download the newest release for this model to this computer and stop
    #[arg(long, conflicts_with_all = ["file", "install"])]
    pub download_only: bool,
    /// With --install: use this file instead of downloading one
    #[arg(long, value_name = "PAT", requires = "install")]
    pub file: Option<PathBuf>,
    /// Upload the update, let DSM check it and install it; the NAS restarts
    #[arg(long)]
    pub install: bool,
    /// Folder for downloads on this computer; a stopped download is continued there
    #[arg(
        long,
        value_name = "FOLDER",
        default_value = ".",
        conflicts_with = "file"
    )]
    pub dir: PathBuf,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.file {
        Some(pat) => install::run(ctx, pat),
        None => with_web(ctx, args, &Internet::new()?),
    }
}

fn with_web(ctx: &Ctx, args: &Args, web: &dyn Web) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let info = dsm.call(&Call::read("SYNO.Core.System", "info").version(1))?;
    let model = text(&info, "model");
    let shown = text(&info, "firmware_ver");
    let now = DsmVersion::parse(&shown)
        .ok_or_else(|| Error::failed(format!("cannot read the DSM version from {shown:?}")))?;
    let newest = vendor::newest(web, &model, &now);
    if !args.download_only && !args.install {
        return Ok(check(dsm, &model, &now, newest));
    }
    let release = newest?;
    let base = DsmVersion { update: 0, ..now };
    if release.version <= base {
        let mut out = format!("DSM {now} is the newest release that can be downloaded\n");
        if release.update > now.update && release.version == base {
            out += &format!(
                "Update {} for it is only offered by DSM itself: Control Panel > Update & Restore\n",
                release.update
            );
        }
        let data = json!({"current": now.to_string(), "file": null});
        return Ok(Outcome::new(data, out));
    }
    if args.install {
        // Before hundreds of megabytes are downloaded for nothing.
        install::storage_is_normal(dsm)?;
        if ctx.no_input {
            ctx.confirm(&format!("Download and install DSM {}?", release.version))?;
        }
    }
    let file = download(web, &release, &args.dir)?;
    if args.install {
        return install::run(ctx, &file);
    }
    let path = file.display().to_string();
    let out = format!("DSM {} is in {}\n", release.version, safe(&path));
    let checked = release.sha256.is_some();
    let data = json!({"current": now.to_string(), "version": release.version.to_string(),
                      "file": path, "checksum_verified": checked});
    Ok(Outcome::new(data, out))
}

fn download(web: &dyn Web, release: &Release, folder: &Path) -> Result<PathBuf> {
    eprintln!("nasctl: downloading {}", release.file_name);
    vendor::download(web, release, folder)
}

/// What the NAS itself says about updates: `Some` version or text, `None` when up to date.
fn ask_dsm(dsm: &dyn Dsm) -> Result<Option<String>> {
    let answer = dsm.call(&Call::read("SYNO.Core.Upgrade.Server", "check").timeout(120))?;
    let update = match &answer["update"] {
        Value::Object(_) => &answer["update"],
        _ => &answer,
    };
    match &update["available"] {
        Value::Bool(false) => Ok(None),
        Value::Bool(true) => {
            let version = text(update, "version");
            let unnamed = || "an update without a version number".to_string();
            Ok(Some(if version.is_empty() {
                unnamed()
            } else {
                version
            }))
        }
        _ => Err(Error::failed("DSM's answer is not readable")),
    }
}

fn check(dsm: &dyn Dsm, model: &str, now: &DsmVersion, newest: Result<Release>) -> Outcome {
    let own = ask_dsm(dsm);
    let mut out = format!("installed    DSM {now} on {}\n", safe(model));
    let mut available = false;
    let synology = match &newest {
        Ok(r) => {
            let version = DsmVersion {
                update: r.update,
                ..r.version
            };
            available |= version > *now;
            let verdict = if version > *now {
                "newer"
            } else {
                "up to date"
            };
            out += &format!("synology.com DSM {version} ({verdict})\n");
            json!({"version": version.to_string(), "newer": version > *now})
        }
        Err(e) => {
            out += &format!("synology.com unreadable: {}\n", safe(&e.to_string()));
            json!({"unreadable": e.to_string()})
        }
    };
    let nas = match &own {
        Ok(Some(v)) => {
            available = true;
            out += &format!("the NAS      offers {}\n", safe(v));
            json!({"offers": v})
        }
        Ok(None) => {
            out += "the NAS      offers no update\n";
            json!({"offers": null})
        }
        Err(e) => {
            out += &format!("the NAS      unreadable: {}\n", safe(&e.to_string()));
            json!({"unreadable": e.to_string()})
        }
    };
    let attention = available || (newest.is_err() && own.is_err());
    let data = json!({"current": now.to_string(), "update_available": available,
                      "synology": synology, "nas": nas});
    Outcome::new(data, out).with_exit(u8::from(attention))
}
