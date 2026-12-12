//! Searches the shared folders for encrypted files and ransom notes of one campaign with File
//! Station. It sees what the account may read, and knows nothing about other malware.
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::snapshots::{all_shares, flag};
use crate::model::{list, number, text};
use crate::outcome::{Outcome, safe};
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Give up on one search after this many minutes; the result then counts as incomplete
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=1440))]
    pub timeout_minutes: u64,
}

const SEARCH: &str = "SYNO.FileStation.Search";
/// One search each: DSM finds nothing for a comma-separated list.
pub const PATTERNS: [&str; 3] = ["read-me3.txt", "*.L0CK3D", "*.LOCK3D"];
const CAMPAIGN: &str = "C3RB3R";
const PAGE: u64 = 1000;
const MAX_PAGES: u64 = 200;
const SHOWN: usize = 50;
const POLL: Duration = if cfg!(test) {
    Duration::ZERO
} else {
    Duration::from_secs(2)
};

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Scan {
    /// Shared folders that were searched.
    pub searched: Vec<String>,
    /// Shared folders, and folders right below them, that DSM says this account cannot read.
    /// They may contain anything. File Station's search skips folders deeper down without a word.
    pub not_searched: Vec<String>,
    /// How many traces were found.
    pub count: u64,
    /// The first of them.
    pub hits: Vec<String>,
    /// Why the result is incomplete, apart from `not_searched`.
    pub problems: Vec<String>,
}

impl Scan {
    /// Everything was searched and nothing was found.
    pub fn clean(&self) -> bool {
        self.count == 0
            && self.problems.is_empty()
            && self.not_searched.is_empty()
            && !self.searched.is_empty()
    }
    pub fn describe(&self) -> String {
        let mut out = if self.count > 0 {
            format!(
                "{} encrypted files or ransom notes, e.g. {}",
                self.count,
                self.hits
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            format!(
                "no traces of {CAMPAIGN} ({}) in what this account can read of {}",
                PATTERNS.join(", "),
                self.searched.join(", ")
            )
        };
        if !self.not_searched.is_empty() {
            out += &format!(
                "; not searched, because this account has no access: {}",
                self.not_searched.join(", ")
            );
        }
        if !self.problems.is_empty() {
            out += &format!("; incomplete: {}", self.problems.join("; "));
        }
        out
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let scan = scan(&*ctx.dsm, Duration::from_secs(args.timeout_minutes * 60))?;
    let mut text = format!("{}\n", safe(&scan.describe()));
    for hit in &scan.hits {
        text += &format!("  {}\n", safe(hit));
    }
    if scan.count > 0 {
        text += "Files may still be being encrypted. Do not switch the NAS off or restart it; \
                 run `nasctl incident contain` and read docs/incident.md.\n";
    }
    Ok(Outcome::new(&scan, text).with_exit((!scan.clean()).into()))
}

/// `Err` only when not even one shared folder can be listed.
pub fn scan(dsm: &dyn Dsm, timeout: Duration) -> Result<Scan> {
    let visible = dsm.call(
        &Call::read("SYNO.FileStation.List", "list_share")
            .version(2)
            .arg("offset", 0)
            .arg("limit", 0),
    )?;
    let mut scan = Scan::default();
    let mut folders = Vec::new();
    for s in list(&visible, "shares") {
        let path = text(s, "path");
        if !path.is_empty() {
            scan.searched.push(path.trim_start_matches('/').to_string());
            folders.push(path);
        }
    }
    if folders.is_empty() {
        return Err(Error::failed(
            "this account sees no shared folder in File Station, so nothing was searched",
        ));
    }
    if number(&visible, "total").is_some_and(|n| n > folders.len() as u64) {
        scan.problems
            .push("DSM did not list every shared folder".into());
    }
    match all_shares(dsm) {
        Ok(all) if !all.is_empty() => {
            scan.not_searched = all
                .into_iter()
                .filter(|n| !scan.searched.iter().any(|s| s.eq_ignore_ascii_case(n)))
                .collect();
        }
        Ok(_) => scan.problems.push(UNKNOWN_SHARES.into()),
        Err(e) => scan.problems.push(format!("{UNKNOWN_SHARES}: {e}")),
    }
    for folder in &folders {
        match closed_folders(dsm, folder) {
            Ok(closed) => scan.not_searched.extend(closed),
            Err(e) => scan.problems.push(format!(
                "cannot tell which folders in {} are closed to this account: {e}",
                folder.trim_start_matches('/')
            )),
        }
    }
    for pattern in PATTERNS {
        if let Err(e) = search(dsm, &folders, pattern, timeout, &mut scan) {
            scan.problems.push(format!("search for {pattern}: {e}"));
        }
    }
    Ok(scan)
}

/// The folders right below `share` that DSM reports as not readable.
fn closed_folders(dsm: &dyn Dsm, share: &str) -> Result<Vec<String>> {
    let mut closed = Vec::new();
    let mut offset = 0;
    for _ in 0..MAX_PAGES {
        let v = dsm.call(
            &Call::read("SYNO.FileStation.List", "list")
                .version(2)
                .arg("folder_path", share)
                .arg("filetype", "dir")
                .arg("additional", vec!["perm"])
                .arg("offset", offset)
                .arg("limit", PAGE),
        )?;
        let files = v["files"]
            .as_array()
            .ok_or_else(|| Error::failed("DSM returned no list of folders"))?;
        for f in files {
            let acl = &f["additional"]["perm"]["acl"];
            // Reading a folder takes both; a missing field says nothing.
            if ["read", "exec"]
                .iter()
                .any(|k| flag(&acl[*k]) == Some(false))
            {
                closed.push(text(f, "path").trim_start_matches('/').to_string());
            }
        }
        offset += files.len() as u64;
        if files.is_empty() || offset >= number(&v, "total").unwrap_or(0) {
            return Ok(closed);
        }
    }
    Err(Error::failed("more folders than can be read"))
}

const UNKNOWN_SHARES: &str = "cannot tell whether there are more shared folders";

/// A search is a background job that leaves nothing behind once it is cleaned up, so these
/// calls are reads.
fn search(
    dsm: &dyn Dsm,
    folders: &[String],
    pattern: &str,
    timeout: Duration,
    scan: &mut Scan,
) -> Result<()> {
    let started = dsm.call(
        &Call::read(SEARCH, "start")
            .version(2)
            .arg("folder_path", folders.to_vec())
            .arg("recursive", true)
            .arg("pattern", pattern),
    )?;
    let task = text(&started, "taskid");
    if task.is_empty() {
        return Err(Error::failed("DSM did not start the search"));
    }
    let result = collect(dsm, &task, timeout, scan);
    for method in ["stop", "clean"] {
        // The search is over; a leftover job is not worth failing for.
        let _ = dsm.call(
            &Call::read(SEARCH, method)
                .version(2)
                .arg("taskid", vec![task.clone()]),
        );
    }
    result
}

fn collect(dsm: &dyn Dsm, task: &str, timeout: Duration, scan: &mut Scan) -> Result<()> {
    let page = |offset: u64, limit: u64| {
        dsm.call(
            &Call::read(SEARCH, "list")
                .version(2)
                .arg("taskid", task)
                .arg("offset", offset)
                .arg("limit", limit),
        )
    };
    let start = Instant::now();
    let mut timed_out = false;
    while flag(&page(0, 1)?["finished"]) != Some(true) {
        if start.elapsed() >= timeout {
            timed_out = true;
            break;
        }
        std::thread::sleep(POLL);
    }
    // What an unfinished search already found still counts.
    let mut offset = 0;
    for _ in 0..MAX_PAGES {
        let v = page(offset, PAGE)?;
        let files = list(&v, "files");
        for f in files {
            let path = text(f, "path");
            let name = path.rsplit('/').next().unwrap_or_default();
            if is_trace(name) {
                scan.count += 1;
                if scan.hits.len() < SHOWN {
                    scan.hits.push(path);
                }
            }
        }
        offset += files.len() as u64;
        let total = number(&v, "total").unwrap_or(0);
        if files.is_empty() && offset < total {
            return Err(Error::failed("DSM returned only a part of the results"));
        }
        if files.is_empty() || (offset >= total && total > 0) {
            return if timed_out {
                Err(Error::failed("not finished in time"))
            } else {
                Ok(())
            };
        }
    }
    Err(Error::failed("more results than can be read"))
}

/// DSM's search also matches parts of names.
fn is_trace(name: &str) -> bool {
    let name = name.to_lowercase();
    name == "read-me3.txt" || name.ends_with(".l0ck3d") || name.ends_with(".lock3d")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::{Value, json};

    /// Two shares, `docs` and `homes`, whose search finds `files` for the matching pattern.
    pub fn searchable(dsm: FakeDsm, files: &'static [&'static str]) -> FakeDsm {
        let mut pattern = String::new();
        dsm.on(
            "SYNO.FileStation.List",
            "list_share",
            json!({"shares": [{"path": "/docs"}, {"path": "/homes"}], "total": 2}),
        )
        .on(
            "SYNO.Core.Share",
            "list",
            json!({"shares": [{"name": "docs"}, {"name": "homes"}]}),
        )
        .on(
            "SYNO.FileStation.List",
            "list",
            json!({"files": [], "total": 0}),
        )
        .handle(move |c| {
            (c.api == SEARCH).then(|| {
                if c.method == "start" {
                    pattern = c.params["pattern"].as_str().unwrap().replace('*', "");
                    return Ok(json!({"taskid": "t1"}));
                }
                if c.method != "list" {
                    return Ok(Value::Null);
                }
                let from = c.params["offset"].as_u64().unwrap() as usize;
                let n = c.params["limit"].as_u64().unwrap() as usize;
                let all: Vec<_> = files.iter().filter(|f| f.contains(&pattern)).collect();
                let page: Vec<_> = all
                    .iter()
                    .skip(from)
                    .take(n)
                    .map(|f| json!({"path": f}))
                    .collect();
                Ok(json!({"files": page, "total": all.len(), "finished": true}))
            })
        })
    }

    fn scan_of(dsm: &FakeDsm) -> Scan {
        scan(dsm, Duration::ZERO).unwrap()
    }

    #[test]
    fn one_search_per_pattern_and_nothing_is_left_behind() {
        let dsm = searchable(FakeDsm::new(), &[]);
        let s = scan_of(&dsm);
        assert!(s.clean());
        assert_eq!(s.searched, ["docs", "homes"]);
        assert!(dsm.writes().is_empty());
        for method in ["start", "stop", "clean"] {
            let n = dsm.calls().iter().filter(|c| c.method == method).count();
            assert_eq!(n, 3, "{method}");
        }
    }

    #[test]
    fn counts_only_real_traces() {
        let dsm = searchable(
            FakeDsm::new(),
            &[
                "/docs/a.pdf.L0CK3D",
                "/docs/about.L0CK3D.txt",
                "/docs/read-me3.txt",
                "/docs/old-read-me3.txt",
            ],
        );
        let s = scan_of(&dsm);
        assert_eq!(s.count, 2);
        assert_eq!(s.hits, ["/docs/read-me3.txt", "/docs/a.pdf.L0CK3D"]);
        assert!(!s.clean());
        let o = run(&dsm.ctx(), &Args { timeout_minutes: 1 }).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.contains("incident contain"));
    }

    #[test]
    fn what_was_not_searched_is_never_clean() {
        let dsm = searchable(FakeDsm::new(), &[]).on(
            "SYNO.Core.Share",
            "list",
            json!({"shares": [{"name": "docs"}, {"name": "secret"}]}),
        );
        let s = scan_of(&dsm);
        assert_eq!(s.not_searched, ["secret"]);
        assert!(!s.clean() && s.describe().contains("secret"));

        for broken in [
            searchable(FakeDsm::new(), &[]).fails(SEARCH, "start", 400),
            searchable(FakeDsm::new(), &[]).fails(SEARCH, "list", 599),
            searchable(FakeDsm::new(), &[]).on(SEARCH, "list", json!({"files": [], "total": 0})),
            searchable(FakeDsm::new(), &[]).on(
                SEARCH,
                "list",
                json!({"files": [], "total": 5, "finished": true}),
            ),
            searchable(FakeDsm::new(), &[]).fails("SYNO.Core.Share", "list", 105),
        ] {
            let s = scan_of(&broken);
            assert!(!s.problems.is_empty() && !s.clean());
        }
        let blind = FakeDsm::new().on("SYNO.FileStation.List", "list_share", json!({"shares": []}));
        assert!(scan(&blind, Duration::ZERO).is_err());
    }

    #[test]
    fn folders_this_account_cannot_read_count_as_not_searched() {
        let folder = |path: &str, read: bool, exec: bool| {
            json!({"path": path, "isdir": true,
                   "additional": {"perm": {"acl": {"read": read, "exec": exec}}}})
        };
        let files = json!([
            folder("/docs/a", true, true),
            folder("/docs/private", false, true),
            folder("/docs/shut", true, false),
            {"path": "/docs/unknown"},
        ]);
        let dsm = searchable(FakeDsm::new(), &[]).handle(move |c| {
            (c.method == "list" && c.params.get("folder_path") == Some(&json!("/docs")))
                .then(|| Ok(json!({"files": files, "total": 4})))
        });
        let s = scan_of(&dsm);
        assert_eq!(s.not_searched, ["docs/private", "docs/shut"]);
        assert!(!s.clean());
        let o = run(&dsm.ctx(), &Args { timeout_minutes: 1 }).unwrap();
        assert_eq!(o.exit, 1, "what was not searched is no good news");
        assert!(o.text.contains("docs/private"));
        let blind = searchable(FakeDsm::new(), &[]).fails("SYNO.FileStation.List", "list", 408);
        assert!(!scan_of(&blind).clean());
    }

    #[test]
    fn a_clean_result_says_what_it_is_about() {
        let o = run(
            &searchable(FakeDsm::new(), &[]).ctx(),
            &Args { timeout_minutes: 1 },
        )
        .unwrap();
        assert_eq!(o.exit, 0);
        assert!(
            o.text.contains("no traces of C3RB3R") && o.text.contains("can read of docs, homes"),
            "{}",
            o.text
        );
    }

    #[test]
    fn an_unfinished_search_still_reports_what_it_found() {
        let dsm = searchable(FakeDsm::new(), &[]).on(
            SEARCH,
            "list",
            json!({"files": [{"path": "/docs/x.L0CK3D"}], "total": 1, "finished": false}),
        );
        let s = scan_of(&dsm);
        assert_eq!(s.count, 3);
        assert!(s.problems[0].contains("not finished"));
    }
}
