//! File Station helpers. Paths are File Station paths (`/share/folder/file`), not `/volume1/...`.
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, number, text};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::time::Duration;

/// DSM's "no such file", as an answer to a call or inside one record of `getinfo`.
const NO_SUCH_FILE: i64 = 408;
const PAGE: u64 = 1000;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Entry {
    pub path: String,
    pub name: String,
    pub folder: bool,
    pub size: Option<u64>,
    /// Seconds since 1970.
    pub modified: Option<u64>,
    /// Where it is on the NAS's own file system, e.g. `/volume1/docker/app`.
    #[serde(skip)]
    pub real_path: String,
}

impl Entry {
    fn parse(v: &Value) -> Self {
        let more = &v["additional"];
        let folder = v["isdir"] == true;
        Entry {
            // Names keep their spaces, so `model::text` (which trims) is not used for them.
            path: v["path"].as_str().unwrap_or_default().to_string(),
            name: v["name"].as_str().unwrap_or_default().to_string(),
            folder,
            size: if folder { None } else { number(more, "size") },
            modified: number(&more["time"], "mtime"),
            real_path: more["real_path"].as_str().unwrap_or_default().to_string(),
        }
    }
}

/// Waits between two polls. Tests do not wait.
pub(crate) fn pause(time: Duration) {
    if !cfg!(test) {
        std::thread::sleep(time);
    }
}

/// Checks a path and removes doubled and trailing slashes. `..` is refused: what DSM makes of it
/// is not worth finding out when deleting.
pub fn clean_path(path: &str) -> Result<String> {
    let bad = |why: &str| Err(Error::Usage(format!("{path:?}: {why}")));
    if !path.starts_with('/') {
        return bad("a path on the NAS starts with a shared folder, e.g. /docs/a.txt");
    }
    if path.contains('\0') {
        return bad("not a valid path");
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| matches!(*p, "." | "..")) {
        return bad("`.` and `..` are not allowed");
    }
    if parts.is_empty() {
        return bad("no shared folder given");
    }
    Ok(format!("/{}", parts.join("/")))
}

/// `/docs/sub/a.txt` -> (`/docs/sub`, `a.txt`). `None` for a shared folder itself.
pub fn split_path(path: &str) -> Option<(&str, &str)> {
    path.rsplit_once('/')
        .filter(|(folder, name)| !folder.is_empty() && !name.is_empty())
}

/// Looks the paths up, in the order given; `None` where nothing is there.
pub fn stat(dsm: &dyn Dsm, paths: &[&str]) -> Result<Vec<Option<Entry>>> {
    if paths.is_empty() {
        return Ok(vec![]);
    }
    let call = Call::read("SYNO.FileStation.List", "getinfo")
        .version(2)
        .arg("path", json!(paths))
        .arg("additional", json!(["real_path", "size", "time", "type"]));
    let answer = match dsm.call(&call) {
        Err(Error::Dsm {
            code: NO_SUCH_FILE, ..
        }) if paths.len() == 1 => return Ok(vec![None]),
        other => other?,
    };
    let files = list(&answer, "files");
    paths
        .iter()
        .enumerate()
        .map(|(i, path)| {
            let record = files
                .iter()
                .find(|f| f["path"].as_str() == Some(path))
                .or_else(|| files.get(i).filter(|_| files.len() == paths.len()))
                .ok_or_else(|| Error::failed(format!("DSM did not answer for {path}")))?;
            match record["code"].as_i64() {
                None | Some(0) => Ok(Some(Entry::parse(record))),
                Some(NO_SUCH_FILE) => Ok(None),
                Some(code) => Err(Error::Dsm {
                    api: call.api.clone(),
                    method: format!("{} {path}", call.method),
                    code,
                    details: Value::Null,
                }),
            }
        })
        .collect()
}

pub fn stat_one(dsm: &dyn Dsm, path: &str) -> Result<Option<Entry>> {
    Ok(stat(dsm, &[path])?.pop().flatten())
}

/// The shared folders this account can open.
pub fn shares(dsm: &dyn Dsm) -> Result<Vec<Entry>> {
    pages(dsm, "shares", |offset| {
        Call::read("SYNO.FileStation.List", "list_share")
            .version(2)
            .arg("offset", offset)
            .arg("limit", PAGE)
            .arg("additional", json!(["real_path", "time"]))
    })
}

pub fn list_folder(dsm: &dyn Dsm, folder: &str) -> Result<Vec<Entry>> {
    pages(dsm, "files", |offset| {
        Call::read("SYNO.FileStation.List", "list")
            .version(2)
            .arg("folder_path", folder)
            .arg("offset", offset)
            .arg("limit", PAGE)
            .arg("sort_by", "name")
            .arg("additional", json!(["size", "time", "type"]))
    })
}

fn pages(dsm: &dyn Dsm, key: &str, call: impl Fn(u64) -> Call) -> Result<Vec<Entry>> {
    let mut all = vec![];
    loop {
        let answer = dsm.call(&call(all.len() as u64))?;
        let page = list(&answer, key);
        all.extend(page.iter().map(Entry::parse));
        let total = number(&answer, "total").unwrap_or(0);
        if page.is_empty() || all.len() as u64 >= total {
            return Ok(all);
        }
    }
}

/// Creates a folder and checks that it is there. An existing one is fine.
pub fn make_folder(dsm: &dyn Dsm, path: &str, parents: bool) -> Result<()> {
    let Some((parent, name)) = split_path(path) else {
        return Err(Error::Usage(format!(
            "{path} would be a shared folder; create those in DSM's Control Panel"
        )));
    };
    let call = Call::write("SYNO.FileStation.CreateFolder", "create")
        .version(2)
        .arg("folder_path", json!([parent]))
        .arg("name", json!([name]))
        .arg("force_parent", parents);
    dsm.call(&call)?;
    match stat_one(dsm, path)? {
        Some(e) if e.folder => Ok(()),
        Some(_) => Err(Error::failed(format!("{path} exists and is not a folder"))),
        None => Err(Error::failed(format!(
            "DSM reported success, but {path} does not exist"
        ))),
    }
}

/// Uploads one file and compares its size afterwards.
pub fn upload(
    dsm: &dyn Dsm,
    folder: &str,
    name: &str,
    size: u64,
    body: Box<dyn Read + Send>,
    overwrite: bool,
) -> Result<()> {
    let mut call = Call::write("SYNO.FileStation.Upload", "upload")
        .version(2)
        .arg("path", folder)
        .arg("create_parents", false)
        .timeout(6 * 3600);
    // `overwrite=false` makes DSM skip an existing file and still report success. Without the
    // parameter it answers with an error, which is what the caller wants to know.
    if overwrite {
        call = call.arg("overwrite", true);
    }
    dsm.upload(&call, name, size, body)?;
    let path = format!("{folder}/{name}");
    match stat_one(dsm, &path)? {
        Some(e) if e.size == Some(size) => Ok(()),
        Some(e) => Err(Error::failed(format!(
            "{path} has {:?} bytes on the NAS instead of {size}",
            e.size
        ))),
        None => Err(Error::failed(format!(
            "DSM reported success, but {path} does not exist"
        ))),
    }
}

pub fn download(dsm: &dyn Dsm, path: &str, to: &mut dyn Write) -> Result<u64> {
    let call = Call::read("SYNO.FileStation.Download", "download")
        .version(2)
        .arg("path", path)
        .arg("mode", "download")
        .timeout(6 * 3600);
    dsm.download(&call, to)
}

/// Deletes files and folders with everything in them, waits for the end and checks that they are
/// gone. Callers confirm first.
pub fn delete(dsm: &dyn Dsm, paths: &[&str]) -> Result<()> {
    if let Some(p) = paths.iter().find(|p| split_path(p).is_none()) {
        return Err(Error::Usage(format!(
            "{p} is a shared folder and is not deleted here"
        )));
    }
    let call = Call::write("SYNO.FileStation.Delete", "start")
        .version(2)
        .arg("path", json!(paths))
        .arg("recursive", true);
    let started = dsm.call(&call)?;
    let id = text(&started, "taskid");
    if id.is_empty() {
        return Err(Error::failed("DSM did not say which task deletes"));
    }
    let status = Call::read("SYNO.FileStation.Delete", "status")
        .version(2)
        .arg("taskid", id);
    loop {
        match dsm.call(&status)?["finished"].as_bool() {
            Some(true) => break,
            Some(false) => pause(Duration::from_millis(500)),
            None => {
                return Err(Error::failed(
                    "DSM does not say whether the delete finished",
                ));
            }
        }
    }
    let left: Vec<String> = stat(dsm, paths)?
        .into_iter()
        .flatten()
        .map(|e| e.path)
        .collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(Error::failed(format!("not deleted: {}", left.join(", "))))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    #[test]
    fn paths() {
        assert_eq!(clean_path("/docs//a b/").unwrap(), "/docs/a b");
        for bad in ["", "docs", "/", "//", "/docs/../etc", "/docs/.", "/a\0"] {
            assert_eq!(clean_path(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        assert_eq!(split_path("/docs/sub/a"), Some(("/docs/sub", "a")));
        assert_eq!(split_path("/docs"), None);
    }

    #[test]
    fn missing_files_and_other_errors_are_told_apart() {
        let dsm = FakeDsm::new().on(
            "SYNO.FileStation.List",
            "getinfo",
            json!({"files": [
                {"path": "/d/a", "name": "a", "isdir": false, "additional": {"size": "3"}},
                {"path": "/d/b", "code": 408},
            ]}),
        );
        let found = stat(&dsm, &["/d/b", "/d/a"]).unwrap();
        assert_eq!(found[0], None);
        assert_eq!(found[1].as_ref().unwrap().size, Some(3));
        let dsm = FakeDsm::new().on(
            "SYNO.FileStation.List",
            "getinfo",
            json!({"files": [{"path": "/d/b", "code": 407}]}),
        );
        assert!(stat(&dsm, &["/d/b"]).is_err());
    }

    #[test]
    fn long_folders_are_read_in_pages() {
        let dsm = FakeDsm::new().handle(|c| {
            let offset = c.params["offset"].as_u64().unwrap();
            let files: Vec<Value> = (offset..(offset + 1000).min(1500))
                .map(|i| json!({"path": format!("/d/{i}"), "name": i.to_string()}))
                .collect();
            Some(Ok(json!({"files": files, "total": 1500})))
        });
        assert_eq!(list_folder(&dsm, "/d").unwrap().len(), 1500);
        assert_eq!(dsm.calls().len(), 2);
    }

    #[test]
    fn a_delete_that_leaves_the_file_is_a_failure() {
        let dsm = FakeDsm::new()
            .on("SYNO.FileStation.Delete", "start", json!({"taskid": "t"}))
            .on(
                "SYNO.FileStation.Delete",
                "status",
                json!({"finished": true}),
            )
            .on(
                "SYNO.FileStation.List",
                "getinfo",
                json!({"files": [{"path": "/d/a", "name": "a"}]}),
            );
        assert!(delete(&dsm, &["/d/a"]).is_err());
        let before = dsm.writes().len();
        assert!(delete(&dsm, &["/d"]).is_err());
        assert_eq!(dsm.writes().len(), before);
    }
}
