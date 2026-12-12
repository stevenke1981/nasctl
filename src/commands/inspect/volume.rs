//! `nasctl volume list` and `nasctl volume atime ID relatime|noatime`.
use super::finding::Level;
use super::states;
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::model::number;
use crate::model::storage::{Storage, Volume};
use crate::outcome::{Outcome, safe, table};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// List volumes with their state, usage, access-time setting and capacity warning level
    List,
    /// Change whether reading a file updates its access time
    Atime {
        /// Volume id such as volume_1, or its path such as /volume1
        id: String,
        mode: Atime,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Atime {
    Relatime,
    Noatime,
}

impl Atime {
    fn word(self) -> &'static str {
        match self {
            Atime::Relatime => "relatime",
            Atime::Noatime => "noatime",
        }
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.action {
        Action::List => list(ctx),
        Action::Atime { id, mode } => atime(ctx, id, *mode),
    }
}

/// The capacity warning level in percent; the error says why it could not be read.
fn warn_percent(ctx: &Ctx, v: &Volume) -> Result<u64> {
    let call = Call::read("SYNO.Core.Storage.Volume", "conf_get")
        .version(1)
        .arg("volume_path", v.path.clone());
    let answer = ctx.dsm.call(&call)?;
    number(&answer, "capacity_warn_percent").ok_or_else(|| {
        Error::failed(format!(
            "DSM's answer for {} has no capacity_warn_percent",
            safe(&v.id)
        ))
    })
}

fn list(ctx: &Ctx) -> Result<Outcome> {
    let storage = Storage::load(ctx.dsm.as_ref())?;
    let mut level = Level::Ok;
    let mut rows = vec![
        ["ID", "PATH", "STATUS", "FS", "USED", "ATIME", "WARN AT"]
            .map(String::from)
            .to_vec(),
    ];
    let mut items = Vec::new();
    if storage.volumes.is_empty() {
        level = Level::Unreadable;
    }
    for v in &storage.volumes {
        level = level.min(states::classify(&v.status));
        let warn = warn_percent(ctx, v);
        if warn.is_err() {
            level = level.min(Level::Unreadable);
        }
        let used = match (v.used, v.total.filter(|t| *t > 0)) {
            (Some(u), Some(t)) => format!("{}%", u.saturating_mul(100) / t),
            _ => "?".into(),
        };
        let or = |s: &str| {
            if s.is_empty() {
                "?".to_string()
            } else {
                s.to_string()
            }
        };
        rows.push(vec![
            v.id.clone(),
            or(&v.path),
            or(&v.status),
            or(&v.fs),
            used,
            or(&v.atime),
            match &warn {
                Ok(w) => format!("{w}%"),
                Err(e) => format!("unreadable: {e}"),
            },
        ]);
        items.push(
            json!({"volume": v, "capacity_warn_percent": warn.as_ref().ok(),
                          "capacity_warn_unreadable": warn.as_ref().err().map(|e| e.to_string())}),
        );
    }
    let text = if storage.volumes.is_empty() {
        "DSM reported no volumes.\n".to_string()
    } else {
        table(&rows)
    };
    Ok(Outcome::new(json!({"level": level, "volumes": items}), text).with_exit(level.exit()))
}

fn find<'a>(s: &'a Storage, id: &str) -> Result<&'a Volume> {
    let want = id.trim().trim_start_matches('/');
    s.volumes
        .iter()
        .find(|v| v.id == id.trim() || v.path.trim_start_matches('/') == want)
        .ok_or_else(|| {
            let known: Vec<&str> = s.volumes.iter().map(|v| v.id.as_str()).collect();
            Error::Usage(format!(
                "no volume {:?}; DSM lists: {}",
                safe(id),
                safe(&known.join(", "))
            ))
        })
}

fn atime(ctx: &Ctx, id: &str, mode: Atime) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let storage = Storage::load(dsm)?;
    let vol = find(&storage, id)?;
    if states::classify(&vol.status) != Level::Ok {
        return Err(Error::failed(format!(
            "volume {} has status {:?}; nothing was changed",
            safe(&vol.id),
            vol.status
        )));
    }
    if vol.atime == mode.word() {
        return Ok(Outcome::new(
            json!({"changed": false, "volume": vol.id, "atime": vol.atime}),
            format!(
                "{} already uses {}; nothing was sent.\n",
                safe(&vol.id),
                mode.word()
            ),
        ));
    }
    // DSM resets the description and the capacity warning level to defaults unless they are
    // sent back unchanged, so without the current warning level nothing is written.
    let warn = warn_percent(ctx, vol).map_err(|e| {
        Error::failed(format!(
            "cannot read the current capacity warning level ({e}); changing the setting would reset it, so nothing was changed"
        ))
    })?;
    let call = Call::write("SYNO.Storage.CGI.Volume", "set_setting")
        .version(1)
        .arg(
            "space_id",
            if vol.path.is_empty() {
                vol.id.clone()
            } else {
                vol.path.clone()
            },
        )
        .arg("desc", vol.description.clone())
        .arg("atime_opt", mode.word())
        .arg("capacity_warn_percent", warn);
    dsm.call(&call)?;

    // DSM says success for settings it ignored: read everything back.
    let after = Storage::load(dsm)?;
    let now = find(&after, &vol.id)?;
    let warn_after = warn_percent(ctx, now)?;
    let mut wrong = Vec::new();
    if now.atime != mode.word() {
        wrong.push(format!(
            "the access-time setting is {:?}, not {}",
            now.atime,
            mode.word()
        ));
    }
    if now.description != vol.description {
        wrong.push(format!(
            "the description changed from {:?} to {:?}",
            vol.description, now.description
        ));
    }
    if warn_after != warn {
        wrong.push(format!(
            "the capacity warning level changed from {warn}% to {warn_after}%"
        ));
    }
    if !wrong.is_empty() {
        return Err(Error::failed(format!(
            "DSM answered success but read back differently: {}",
            safe(&wrong.join("; "))
        )));
    }
    Ok(Outcome::new(
        json!({"changed": true, "volume": vol.id, "atime": now.atime,
               "capacity_warn_percent": warn_after}),
        format!(
            "{} now uses {} (read back from DSM); description and capacity warning ({warn_after}%) are unchanged.\n",
            safe(&vol.id),
            mode.word()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    /// A DSM whose `set_setting` changes what `load_info` and `conf_get` answer next.
    fn dsm(apply_atime: bool, keep_warn: bool) -> (FakeDsm, Arc<Mutex<(String, u64)>>) {
        let state = Arc::new(Mutex::new(("relatime".to_string(), 80u64)));
        let s = state.clone();
        let d = FakeDsm::new().handle(move |c| {
            let mut st = s.lock().unwrap();
            match (c.api.as_str(), c.method.as_str()) {
                ("SYNO.Storage.CGI.Storage", "load_info") => Some(Ok(json!({"volumes": [
                    {"id": "volume_1", "status": "normal", "vol_path": "/volume1",
                     "atime_opt": st.0, "desc": "photos", "fs_type": "btrfs",
                     "size": {"total": "100", "used": "10"}}]}))),
                ("SYNO.Core.Storage.Volume", "conf_get") => {
                    Some(Ok(json!({"capacity_warn_percent": st.1})))
                }
                ("SYNO.Storage.CGI.Volume", "set_setting") => {
                    if apply_atime {
                        st.0 = c.params["atime_opt"].as_str().unwrap().to_string();
                    }
                    st.1 = if keep_warn {
                        c.params["capacity_warn_percent"].as_u64().unwrap()
                    } else {
                        90
                    };
                    Some(Ok(Value::Null))
                }
                _ => None,
            }
        });
        (d, state)
    }

    #[test]
    fn atime_sends_the_current_description_and_warning_level_and_reads_back() {
        let (d, _) = dsm(true, true);
        let o = atime(&d.ctx(), "volume_1", Atime::Noatime).unwrap();
        let w = d.writes();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].params["desc"], "photos");
        assert_eq!(w[0].params["capacity_warn_percent"], 80);
        assert_eq!(w[0].params["atime_opt"], "noatime");
        assert_eq!(o.data["changed"], true);
        // Same by path, and already set: no second write.
        let o = atime(&d.ctx(), "/volume1", Atime::Noatime).unwrap();
        assert_eq!(o.data["changed"], false);
        assert_eq!(d.writes().len(), 1);
    }

    #[test]
    fn success_that_did_not_take_effect_is_a_failure() {
        let (d, _) = dsm(false, true);
        let e = atime(&d.ctx(), "volume_1", Atime::Noatime).unwrap_err();
        assert!(e.to_string().contains("read back differently"), "{e}");
        let (d, _) = dsm(true, false);
        let e = atime(&d.ctx(), "volume_1", Atime::Noatime).unwrap_err();
        assert!(
            e.to_string()
                .contains("capacity warning level changed from 80% to 90%"),
            "{e}"
        );
    }

    #[test]
    fn without_the_warning_level_nothing_is_written() {
        let (d, _) = dsm(true, true);
        let d = d.fails("SYNO.Core.Storage.Volume", "conf_get", 105);
        let e = atime(&d.ctx(), "volume_1", Atime::Noatime).unwrap_err();
        assert!(e.to_string().contains("nothing was changed"), "{e}");
        assert!(d.writes().is_empty());
        let o = list(&d.ctx()).unwrap();
        assert_eq!(
            o.exit, 1,
            "an unreadable warning level is shown, not hidden"
        );
        assert!(o.text.contains("unreadable"));
    }

    #[test]
    fn unknown_volume_and_list() {
        let (d, _) = dsm(true, true);
        assert_eq!(
            atime(&d.ctx(), "volume_9", Atime::Noatime)
                .unwrap_err()
                .exit_code(),
            2
        );
        let o = list(&d.ctx()).unwrap();
        assert_eq!(o.exit, 0);
        assert!(
            o.text.contains("80%") && o.text.contains("relatime"),
            "{}",
            o.text
        );
    }

    #[test]
    fn a_damaged_volume_is_not_written_to() {
        let d = FakeDsm::new().on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            json!({"volumes": [{"id": "volume_1", "status": "crashed", "vol_path": "/volume1"}]}),
        );
        assert!(atime(&d.ctx(), "volume_1", Atime::Noatime).is_err());
        assert!(d.writes().is_empty());
        assert_eq!(list(&d.ctx()).unwrap().exit, 1);
    }
}
