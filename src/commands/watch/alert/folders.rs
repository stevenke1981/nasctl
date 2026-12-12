//! Watched folders: a folder that stops receiving files (camera recordings, backups).
use super::finding::{Finding, Level};
use crate::config::Config;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, text};
use serde_json::{Value, json};

const GROUP: &str = "folders";
/// Levels below the watched folder that are searched, and how many of the newest subfolders of
/// each are entered. Recordings sit in `camera/date/`, so two levels cover them; a folder whose
/// files are deeper looks stale and is reported as such.
const DEPTH: u32 = 2;
const FAN_OUT: usize = 8;
const PAGE: u64 = 1000;

pub fn check(dsm: &dyn Dsm, config: &Config, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in &config.alert.folders {
        let path = f.path.trim();
        let what = format!("the folder {path}");
        if path.is_empty() || f.max_age_minutes == 0 {
            let why = "alert.folders needs a path and a max_age_minutes above 0";
            out.push(Finding::unreadable(GROUP, "folder", path, &what, why));
            continue;
        }
        match newest_mtime(dsm, path, DEPTH) {
            Err(e) => out.push(Finding::unreadable(GROUP, "folder", path, &what, e)),
            Ok(None) => out.push(Finding::condition(
                GROUP,
                Level::Warning,
                "folder_stale",
                path,
                format!("{path} contains no files"),
            )),
            Ok(Some(mtime)) => {
                let age = (now - mtime).max(0) / 60;
                if age > i64::from(f.max_age_minutes) {
                    out.push(Finding::condition(
                        GROUP,
                        Level::Warning,
                        "folder_stale",
                        path,
                        format!(
                            "the newest file in {path} is {age} minutes old (limit {})",
                            f.max_age_minutes
                        ),
                    ));
                }
            }
        }
    }
    out
}

fn mtime(entry: &Value) -> Option<i64> {
    match &entry["additional"]["time"]["mtime"] {
        Value::String(s) => s.trim().parse().ok(),
        n => n.as_i64(),
    }
}

/// Modification time of the newest file in `path`, looking `depth` levels down. `None` when
/// there is no file at all.
fn newest_mtime(dsm: &dyn Dsm, path: &str, depth: u32) -> Result<Option<i64>> {
    let call = Call::read("SYNO.FileStation.List", "list")
        .version(2)
        .arg("folder_path", path)
        .arg("offset", 0)
        .arg("limit", PAGE)
        .arg("sort_by", "mtime")
        .arg("sort_direction", "desc")
        .arg("additional", json!(["time"]));
    let v = dsm.call(&call)?;
    if !v["files"].is_array() {
        return Err(Error::failed("DSM sent no file list"));
    }
    let entries = list(&v, "files");
    let mut newest: Option<i64> = None;
    let mut dirs: Vec<(i64, String)> = Vec::new();
    let mut with_time = 0;
    for e in entries {
        let Some(t) = mtime(e) else { continue };
        with_time += 1;
        if e["isdir"] == true {
            dirs.push((t, text(e, "path")));
        } else {
            newest = newest.max(Some(t));
        }
    }
    if !entries.is_empty() && with_time == 0 {
        return Err(Error::failed("DSM sent no modification times"));
    }
    if depth > 0 {
        dirs.sort_by_key(|d| std::cmp::Reverse(d.0));
        for (_, dir) in dirs.iter().take(FAN_OUT).filter(|(_, d)| !d.is_empty()) {
            newest = newest.max(newest_mtime(dsm, dir, depth - 1)?);
        }
    }
    Ok(newest)
}
