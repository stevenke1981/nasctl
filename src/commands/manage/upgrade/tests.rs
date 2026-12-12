use super::vendor::Part;
use super::*;
use crate::testing::{FakeDsm, dsm_error};
use reqwest::Url;
use std::cell::RefCell;

/// Cut-down answers of the real service.
struct FakeWeb {
    file: Vec<u8>,
    url: &'static str,
    /// The connection breaks after this many bytes.
    breaks_after: RefCell<Option<usize>>,
    asked: RefCell<Vec<String>>,
}

const PAT_URL: &str = "https://global.synologydownload.com/download/DSM/release/7.4.1/90080/\
                       DSM_DS920%2B_90080.pat?model=DS920%2B&bays=4";

impl FakeWeb {
    fn new() -> Self {
        FakeWeb {
            file: b"0123456789".to_vec(),
            url: PAT_URL,
            breaks_after: RefCell::new(None),
            asked: RefCell::default(),
        }
    }
}

struct Breaks(std::io::Cursor<Vec<u8>>);

impl std::io::Read for Breaks {
    fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(to)? {
            0 => Err(std::io::Error::other("connection reset")),
            n => Ok(n),
        }
    }
}

impl Web for FakeWeb {
    fn text(&self, url: &Url) -> Result<String> {
        self.asked.borrow_mut().push(url.to_string());
        let minor = if url.as_str().ends_with("minor=4") {
            4
        } else {
            3
        };
        let (name, build, nano) = if minor == 4 {
            ("7.4.1", 90080, 2)
        } else {
            ("7.3.2", 86009, 6)
        };
        let version = |minor: u32, micro: u32, build: u32, rc: bool| {
            json!({"major": 7, "minor": minor, "micro": micro, "build": build, "rc": rc,
                   "cannot_download": false})
        };
        Ok(json!({"success": true, "info": {
            "pubVers": [version(3, 2, 86009, false), version(4, 1, 90080, false),
                        version(5, 0, 99999, true)],
            "system": {"detail": [{"items": [{"key": "DSM", "dname": name,
                "build_num": build.to_string(), "latest_nano": nano,
                "files": [{"label_ext": " (pat)", "url": self.url}]}]}]},
        }})
        .to_string())
    }
    fn part(&self, url: &Url, from: u64) -> Result<Part> {
        self.asked.borrow_mut().push(format!("{url} from {from}"));
        let rest = self.file.get(from as usize..).unwrap_or_default().to_vec();
        let body: Box<dyn std::io::Read> = match self.breaks_after.borrow_mut().take() {
            Some(n) => Box::new(Breaks(std::io::Cursor::new(rest[..n].to_vec()))),
            None => Box::new(std::io::Cursor::new(rest)),
        };
        Ok(Part {
            from,
            total: Some(self.file.len() as u64),
            body,
        })
    }
}

fn nas(version: &'static str) -> FakeDsm {
    FakeDsm::new()
        .on(
            "SYNO.Core.System",
            "info",
            json!({"model": "DS920+", "firmware_ver": version, "serial": "SN1"}),
        )
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            json!({"storagePools": [{"id": "pool_1", "status": "normal"}],
                   "volumes": [{"id": "volume_1", "status": "normal"}]}),
        )
        .on("SYNO.Core.Upgrade.Patch", "upload", Value::Null)
        .on("SYNO.Core.Upgrade.Patch", "clean", Value::Null)
        .on("SYNO.Core.Upgrade.PreCheck", "start", Value::Null)
        .on("SYNO.Core.Upgrade", "start", Value::Null)
}

fn args(words: &[&str]) -> Args {
    use clap::Parser;
    let words = [&["nasctl", "upgrade"], words].concat();
    match crate::cli::Cli::try_parse_from(words).unwrap().command {
        crate::commands::Command::Upgrade(a) => a,
        _ => unreachable!(),
    }
}

fn methods(dsm: &FakeDsm) -> Vec<String> {
    dsm.writes().iter().map(|c| c.method.clone()).collect()
}

#[test]
fn the_newest_release_is_found_across_minor_versions() {
    let web = FakeWeb::new();
    let ctx = nas("DSM 7.3.2-86009 Update 6").ctx();
    let o = with_web(&ctx, &args(&[]), &web).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["synology"]["version"], "7.4.1-90080 Update 2");
    assert!(o.text.contains("the NAS      unreadable"), "{}", o.text);
    assert!(!o.data.to_string().contains("SN1"));
    let asked = web.asked.borrow().clone();
    assert!(
        asked[0].contains("product=DS920%2B&major=7&minor=3"),
        "{asked:?}"
    );
    assert_eq!(asked.len(), 2);

    let dsm = nas("DSM 7.4.1-90080 Update 2").on(
        "SYNO.Core.Upgrade.Server",
        "check",
        json!({"update": {"available": false}}),
    );
    assert_eq!(
        with_web(&dsm.ctx(), &args(&["--check"]), &web)
            .unwrap()
            .exit,
        0
    );
    assert!(dsm.writes().is_empty());
}

#[test]
fn a_broken_download_is_continued() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().to_str().unwrap();
    let web = FakeWeb::new();
    let dsm = nas("DSM 7.3.2-86009");
    let a = args(&["--download-only", "--dir", dir]);
    *web.breaks_after.borrow_mut() = Some(4);
    assert!(with_web(&dsm.ctx(), &a, &web).is_err());
    assert!(!folder.path().join("DSM_DS920+_90080.pat").exists());
    with_web(&dsm.ctx(), &a, &web).unwrap();
    let file = folder.path().join("DSM_DS920+_90080.pat");
    assert_eq!(std::fs::read(&file).unwrap(), b"0123456789");
    let last = web.asked.borrow().last().unwrap().clone();
    assert!(last.ends_with("from 4"), "{last}");
    assert!(last.starts_with("https://global.download.synology.com/"));
    // A complete file is used again, another one is left alone.
    with_web(&dsm.ctx(), &a, &web).unwrap();
    std::fs::write(&file, "mine").unwrap();
    assert!(with_web(&dsm.ctx(), &a, &web).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"mine");
    assert!(dsm.writes().is_empty());
}

#[test]
fn a_partial_file_that_is_too_long_is_started_again() {
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("DSM_DS920+_90080.pat.part"), [b'x'; 50]).unwrap();
    let a = args(&["--download-only", "--dir", folder.path().to_str().unwrap()]);
    with_web(&nas("DSM 7.3.2-86009").ctx(), &a, &FakeWeb::new()).unwrap();
    let file = folder.path().join("DSM_DS920+_90080.pat");
    assert_eq!(std::fs::read(file).unwrap(), b"0123456789");
}

#[test]
fn only_synology_is_trusted() {
    for url in [
        "http://global.download.synology.com/DSM_DS920%2B_90080.pat",
        "https://synology.com.example.com/DSM_DS920%2B_90080.pat",
        "https://evilsynology.com/DSM_DS920%2B_90080.pat",
        "https://a@global.download.synology.com/DSM_DS920%2B_90080.pat",
        "https://global.download.synology.com:444/DSM_DS920%2B_90080.pat",
        "file:///DSM_DS920%2B_90080.pat",
    ] {
        let web = FakeWeb {
            url,
            ..FakeWeb::new()
        };
        let now = DsmVersion::parse("7.4-90075").unwrap();
        assert!(vendor::newest(&web, "DS920+", &now).is_err(), "{url}");
    }
}

#[test]
fn without_anybody_to_ask_nothing_is_downloaded_for_an_installation() {
    let web = FakeWeb::new();
    let dsm = nas("DSM 7.3.2-86009");
    let e = with_web(&dsm.ctx(), &args(&["--install"]), &web).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(web.asked.borrow().iter().all(|a| !a.contains(" from ")));
    assert!(dsm.writes().is_empty());
}

fn pat() -> (tempfile::TempDir, String) {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("x.pat");
    std::fs::write(&file, "pat").unwrap();
    let path = file.to_str().unwrap().to_string();
    (folder, path)
}

#[test]
fn nothing_is_uploaded_without_confirmation() {
    let (_folder, file) = pat();
    let dsm = nas("DSM 7.3.2-86009");
    let mut ctx = dsm.ctx();
    let a = args(&["--install", "--file", &file]);
    assert_eq!(run(&ctx, &a).unwrap_err().exit_code(), 3);
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    run(&ctx, &a).unwrap();
    assert_eq!(methods(&dsm), ["upload", "start", "start"]);
    let start = dsm.writes().pop().unwrap();
    assert_eq!(
        (start.api.as_str(), &start.params["force"]),
        ("SYNO.Core.Upgrade", &json!(true))
    );
}

#[test]
fn a_degraded_pool_prevents_the_update() {
    let (_folder, file) = pat();
    let a = args(&["--install", "--file", &file]);
    for storage in [
        json!({"storagePools": [{"id": "pool_1", "status": "degraded"}],
               "volumes": [{"id": "volume_1", "status": "normal"}]}),
        json!({"storagePools": [{"id": "pool_1", "status": "normal"}],
               "volumes": [{"id": "volume_1"}]}),
        Value::Null,
    ] {
        let dsm = nas("DSM 7.3.2-86009").on("SYNO.Storage.CGI.Storage", "load_info", storage);
        let mut ctx = dsm.ctx();
        ctx.yes = true;
        assert!(run(&ctx, &a).is_err());
        assert!(dsm.writes().is_empty());
    }
}

#[test]
fn the_upload_is_removed_when_the_update_stops_early() {
    let (_folder, file) = pat();
    let a = args(&["--install", "--file", &file]);
    let answer = |can_continue: bool| {
        move |c: &Call| {
            (c.api == "SYNO.Core.Upgrade.PreCheck").then(|| {
                let Error::Dsm {
                    api, method, code, ..
                } = dsm_error(c, 5223)
                else {
                    unreachable!()
                };
                let details = json!({"can_continue": can_continue, "reason": "read me"});
                Err(Error::Dsm {
                    api,
                    method,
                    code,
                    details,
                })
            })
        }
    };
    let dsm = nas("DSM 7.3.2-86009").handle(answer(false));
    let mut ctx = dsm.ctx();
    ctx.yes = true;
    let e = run(&ctx, &a).unwrap_err();
    assert!(e.to_string().contains("read me"), "{e}");
    assert_eq!(methods(&dsm), ["upload", "start", "clean"]);

    let dsm = nas("DSM 7.3.2-86009").handle(answer(true));
    let mut ctx = dsm.ctx();
    ctx.yes = true;
    let o = run(&ctx, &a).unwrap();
    assert_eq!(o.data["notes"], json!(["reason: read me"]));
    assert_eq!(methods(&dsm), ["upload", "start", "start"]);

    let dsm = nas("DSM 7.3.2-86009").fails("SYNO.Core.Upgrade", "start", 117);
    let mut ctx = dsm.ctx();
    ctx.yes = true;
    assert!(run(&ctx, &a).is_err());
    assert_eq!(methods(&dsm), ["upload", "start", "start", "clean"]);
}
