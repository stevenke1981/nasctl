//! Installing packages and the default install volume.
use super::{POLL, find, wait_for};
use crate::commands::inspect::finding::Level;
use crate::commands::inspect::states;
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::model::packages;
use crate::model::storage::Storage;
use crate::model::{number, text};
use crate::outcome::{Outcome, safe};
use serde_json::{Value, json};

const DEFAULT_VOLUME_API: &str = "SYNO.Core.Package.Setting.Volume";
/// A download of a big package can take a while.
const INSTALL_POLLS: u32 = 900;

/// DSM's default package volume. `None`: none is set (error 4501). 4502 means that DSM refuses
/// to say and nobody knows why, so the caller must be told to name a volume.
pub(super) fn default_volume(ctx: &Ctx) -> Result<Option<String>> {
    match ctx
        .dsm
        .call(&Call::read(DEFAULT_VOLUME_API, "get").version(1))
    {
        Ok(v) => Ok(Some(text(&v, "default_vol")).filter(|s| !s.is_empty())),
        Err(Error::Dsm { code: 4501, .. }) => Ok(None),
        Err(Error::Dsm { code: 4502, .. }) => Err(Error::failed(
            "DSM refuses to say which volume packages go to (error 4502, cause unknown); name one with --volume",
        )),
        Err(e) => Err(e),
    }
}

/// The volume to install on: the one asked for, else the default, else the only normal volume.
fn choose_volume(ctx: &Ctx, asked: Option<&str>) -> Result<String> {
    let storage = Storage::load(ctx.dsm.as_ref())?;
    let usable: Vec<&str> = storage
        .volumes
        .iter()
        .filter(|v| states::classify(&v.status) == Level::Ok && !v.path.is_empty())
        .map(|v| v.path.as_str())
        .collect();
    if let Some(v) = asked {
        let v = v.trim();
        return match usable
            .iter()
            .find(|p| **p == v || p.trim_start_matches('/') == v)
        {
            Some(p) => Ok(p.to_string()),
            None => Err(Error::Usage(format!(
                "{:?} is not a normal volume; DSM has: {}",
                safe(v),
                safe(&usable.join(", "))
            ))),
        };
    }
    if let Some(d) = default_volume(ctx)? {
        return Ok(d);
    }
    match usable[..] {
        [only] => Ok(only.to_string()),
        [] => Err(Error::failed("there is no normal volume to install on")),
        _ => Err(Error::need(
            format!(
                "no default package volume is set and there are several volumes ({}); name one with --volume",
                safe(&usable.join(", "))
            ),
            &["volume"],
        )),
    }
}

pub(super) fn install(ctx: &Ctx, name: &str, volume: Option<&str>) -> Result<Outcome> {
    let name = name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Error::Usage(format!(
            "{:?} is not a package id such as Docker",
            safe(name)
        )));
    }
    let installed = packages::load(ctx.dsm.as_ref())?;
    if let Ok(p) = find(&installed, name) {
        return Err(Error::failed(format!(
            "{} is already installed (version {}, status {})",
            safe(&p.id),
            safe(&p.version),
            safe(&p.status)
        )));
    }
    let volume = choose_volume(ctx, volume)?;
    let call = Call::write("SYNO.Core.Package.Installation", "install")
        .version(1)
        .arg("name", name)
        .arg("volume_path", volume.clone())
        .arg("blqinst", true)
        .arg("is_syno", true)
        .arg("beta", false)
        .arg("installrunpackage", true);
    ctx.dsm.call(&call)?;
    eprintln!("Installing {name} on {volume} ...");

    let task = format!("@SYNOPKG_DOWNLOAD_{name}");
    let mut finished = false;
    for attempt in 0..INSTALL_POLLS {
        let status = ctx.dsm.call(
            &Call::read("SYNO.Core.Package.Installation", "status")
                .version(1)
                .arg("task_id", task.clone()),
        )?;
        if let Some(code) = failure_code(&status) {
            return Err(Error::failed(format!(
                "the installation of {} failed: DSM error code {code}",
                safe(name)
            )));
        }
        if status["finished"].as_bool() == Some(true) {
            finished = true;
            break;
        }
        if attempt + 1 < INSTALL_POLLS {
            std::thread::sleep(POLL * 2);
        }
    }
    if !finished {
        return Err(Error::failed(format!(
            "{} was still installing when nasctl stopped waiting; check Package Center",
            safe(name)
        )));
    }
    // "Finished" is not "installed": ask the package list.
    let (found, now) = wait_for(ctx, name, |p| p.is_some())?;
    let Some(p) = now.filter(|_| found) else {
        return Err(Error::failed(format!(
            "DSM reported the installation of {} as finished, but it is not in the package list",
            safe(name)
        )));
    };
    let running = p.running();
    Ok(Outcome::new(
        json!({"id": p.id, "version": p.version, "status": p.status, "volume": volume}),
        format!(
            "{} {} is installed on {} and its status is {}{}.\n",
            safe(&p.id),
            safe(&p.version),
            safe(&volume),
            if p.status.is_empty() {
                "not reported".to_string()
            } else {
                safe(&p.status)
            },
            if running {
                ""
            } else {
                " (it was asked to start, but is not running)"
            }
        ),
    )
    .with_exit(u8::from(!running)))
}

/// `error.code` of an installation status; the task has failed when there is one.
fn failure_code(status: &Value) -> Option<String> {
    let e = &status["error"];
    if let Some(code) = number(e, "code") {
        return (code != 0).then(|| code.to_string());
    }
    // An error object without a usable code is still an error.
    e.as_object()
        .is_some_and(|o| !o.is_empty())
        .then(|| "unknown".to_string())
}

pub(super) fn default_volume_command(ctx: &Ctx, set: Option<&str>) -> Result<Outcome> {
    let Some(want) = set else {
        let now = default_volume(ctx)?;
        return Ok(Outcome::new(
            json!({"default_volume": now}),
            match &now {
                Some(v) => format!("Packages are installed on {} by default.\n", safe(v)),
                None => "No default package volume is set.\n".to_string(),
            },
        ));
    };
    let volume = choose_volume(ctx, Some(want))?;
    ctx.dsm.call(
        &Call::write(DEFAULT_VOLUME_API, "set")
            .version(1)
            .arg("default_vol", volume.clone()),
    )?;
    let now = default_volume(ctx)?;
    if now.as_deref() != Some(volume.as_str()) {
        return Err(Error::failed(format!(
            "DSM accepted the change, but the default package volume reads back as {}",
            now.as_deref().map_or("none".to_string(), safe)
        )));
    }
    Ok(Outcome::new(
        json!({"default_volume": volume, "changed": true}),
        format!(
            "Packages are installed on {} by default (read back from DSM).\n",
            safe(&volume)
        ),
    ))
}
