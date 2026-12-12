//! Upload, pre-check and start of an update.
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::storage::{Storage, is_normal};
use crate::outcome::{Outcome, safe};
use serde_json::{Value, json};
use std::fs::File;
use std::path::Path;

/// The pre-check has something to say; `can_continue` tells whether it is only a note.
const NOTES: i64 = 5223;

/// An update restarts the NAS, which a degraded or repairing pool may not survive.
pub fn storage_is_normal(dsm: &dyn Dsm) -> Result<()> {
    let s = Storage::load(dsm)?;
    if s.pools.is_empty() || s.volumes.is_empty() {
        return Err(Error::failed(
            "no update: DSM does not show the state of the storage pools and volumes",
        ));
    }
    let pools = s.pools.iter().map(|p| (&p.id, &p.status));
    let bad: Vec<String> = pools
        .chain(s.volumes.iter().map(|v| (&v.id, &v.status)))
        .filter(|(_, status)| !is_normal(status))
        .map(|(id, status)| format!("{} is {}", safe(id), safe(status)))
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(Error::failed(format!(
            "no update while the storage is not normal: {}",
            bad.join(", ")
        )))
    }
}

pub fn run(ctx: &Ctx, pat: &Path) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let cannot = |e: std::io::Error| Error::Usage(format!("cannot read {}: {e}", pat.display()));
    let name = pat
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.to_lowercase().ends_with(".pat"))
        .ok_or_else(|| Error::Usage(format!("{} is not a .pat file", pat.display())))?;
    let file = File::open(pat).map_err(cannot)?;
    let meta = file.metadata().map_err(cannot)?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(Error::Usage(format!(
            "{} is not a .pat file",
            pat.display()
        )));
    }
    storage_is_normal(dsm)?;
    ctx.confirm(&format!(
        "Upload {} ({} MB) to the NAS and let DSM check it? Nothing is installed yet.",
        safe(name),
        meta.len() / 1_000_000
    ))?;
    let upload = Call::write("SYNO.Core.Upgrade.Patch", "upload")
        .version(1)
        .arg("target", "active")
        .timeout(6 * 3600);
    let notes = dsm
        .upload(&upload, name, meta.len(), Box::new(file))
        .and_then(|_| pre_check(dsm))
        .and_then(|notes| {
            let shown: String = notes.iter().map(|n| format!("- {}\n", safe(n))).collect();
            if ctx.yes {
                eprint!("{shown}");
            }
            let heading = if notes.is_empty() {
                ""
            } else {
                "DSM's pre-check says:\n"
            };
            ctx.confirm(&format!(
                "{heading}{shown}Install {} now? The NAS restarts and is not available meanwhile.",
                safe(name)
            ))?;
            // The answer may have taken a while.
            storage_is_normal(dsm)?;
            Ok(notes)
        })
        .map_err(|e| discard(dsm, e))?;
    let start = Call::write("SYNO.Core.Upgrade", "start")
        .version(1)
        .arg("force", true)
        .arg("type", "patch")
        .timeout(600);
    match dsm.call(&start) {
        Ok(_) => {}
        // DSM may already be going down.
        Err(Error::Unreachable(m)) => {
            return Err(Error::Unreachable(format!(
                "{m}; the installation may have started: check the NAS before trying again"
            )));
        }
        Err(e) => return Err(discard(dsm, e)),
    }
    let shown = format!(
        "DSM accepted {} and installs it; the NAS restarts. Check `nasctl upgrade --check` \
         afterwards.\n",
        safe(name)
    );
    Ok(Outcome::new(
        json!({"started": true, "file": name, "notes": notes}),
        shown,
    ))
}

/// Removes the upload again and passes the reason on.
fn discard(dsm: &dyn Dsm, reason: Error) -> Error {
    if matches!(
        reason,
        Error::SignIn(_) | Error::AutoBlocked | Error::CertificateChanged { .. }
    ) {
        eprintln!("nasctl: the uploaded update file is still on the NAS");
        return reason;
    }
    match dsm.call(&Call::write("SYNO.Core.Upgrade.Patch", "clean").version(1)) {
        Ok(_) => reason,
        Err(e) => {
            let note = format!("the uploaded update file could not be removed ({e})");
            match reason {
                Error::Failed(m) => Error::Failed(format!("{m}; {note}")),
                Error::Unreachable(m) => Error::Unreachable(format!("{m}; {note}")),
                Error::NeedInput { message, missing } => Error::NeedInput {
                    message: format!("{message} Also, {note}."),
                    missing,
                },
                e @ Error::Dsm { .. } => Error::failed(format!("{e}; {note}")),
                e => {
                    eprintln!("nasctl: {}", safe(&note));
                    e
                }
            }
        }
    }
}

/// DSM's own check of the uploaded file against this NAS. Returns what the user has to read.
fn pre_check(dsm: &dyn Dsm) -> Result<Vec<String>> {
    let call = Call::write("SYNO.Core.Upgrade.PreCheck", "start")
        .version(1)
        .arg("type", "patch")
        .timeout(600);
    let (answer, noted) = match dsm.call(&call) {
        Ok(v) => (v, false),
        Err(Error::Dsm {
            code: NOTES,
            details,
            ..
        }) => (details, true),
        Err(e) => return Err(e),
    };
    let mut notes = vec![];
    collect(&answer, &mut notes);
    let (mut yes, mut no) = (false, false);
    verdict(&answer, &mut yes, &mut no);
    if !yes && !no && is_pending(&answer) {
        return Err(Error::failed(
            "no update: DSM has not finished its pre-check, and nasctl cannot follow it; install \
             this update in Control Panel",
        ));
    }
    if no || (noted && !yes) {
        return Err(Error::failed(format!(
            "DSM's pre-check does not allow this update: {}",
            safe(&notes.join("; "))
        )));
    }
    if noted && notes.is_empty() {
        notes.push("something to read that DSM does not spell out; see Control Panel".into());
    }
    Ok(notes)
}

/// An answer that only says that the check was started is not a result.
fn is_pending(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().any(|(key, v)| {
            let key = key.to_lowercase();
            key.contains("task")
                || (key.contains("finish") && *v == false)
                || (key == "progress" && !v.is_null())
                || (key == "status"
                    && v.as_str()
                        .is_some_and(|s| ["running", "checking", "waiting"].contains(&s)))
                || is_pending(v)
        }),
        Value::Array(a) => a.iter().any(is_pending),
        _ => false,
    }
}

/// Looks for `can_continue` at any depth: where it is differs between versions.
fn verdict(v: &Value, yes: &mut bool, no: &mut bool) {
    match v {
        Value::Object(o) => {
            match o.get("can_continue") {
                Some(Value::Bool(true)) => *yes = true,
                Some(_) => *no = true,
                None => {}
            }
            o.values().for_each(|v| verdict(v, yes, no));
        }
        Value::Array(a) => a.iter().for_each(|v| verdict(v, yes, no)),
        _ => {}
    }
}

/// All texts in an answer whose form is not known, with their field names.
fn collect(v: &Value, notes: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            for (key, v) in o {
                match v {
                    Value::String(s) if !s.trim().is_empty() => notes.push(format!("{key}: {s}")),
                    v => collect(v, notes),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| collect(v, notes)),
        Value::String(s) if !s.trim().is_empty() => notes.push(s.clone()),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    #[test]
    fn a_check_that_only_started_is_no_approval() {
        for answer in [
            json!({"taskid": "a"}),
            json!({"finished": false}),
            json!({"data": {"status": "running"}}),
        ] {
            let dsm = FakeDsm::new().on("SYNO.Core.Upgrade.PreCheck", "start", answer.clone());
            assert!(pre_check(&dsm).is_err(), "{answer}");
        }
        for answer in [
            json!({}),
            json!({"finished": true}),
            json!({"can_continue": true}),
        ] {
            let dsm = FakeDsm::new().on("SYNO.Core.Upgrade.PreCheck", "start", answer.clone());
            assert!(pre_check(&dsm).is_ok(), "{answer}");
        }
    }
}
