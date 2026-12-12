use super::*;
use crate::testing::FakeDsm;

fn record(path: &str, size: Option<u64>) -> serde_json::Value {
    let name = path.rsplit('/').next();
    json!({"path": path, "name": name, "isdir": size.is_none(),
           "additional": {"size": size, "time": {"mtime": 1_700_000_000}}})
}

/// Files with these sizes exist (folders: `None`).
fn nas(files: &'static [(&'static str, Option<u64>)]) -> FakeDsm {
    let mut gone: Vec<String> = vec![];
    FakeDsm::new()
        .handle(move |c| match (c.api.as_str(), c.method.as_str()) {
            ("SYNO.FileStation.List", "getinfo") => {
                let records: Vec<_> = c.params["path"]
                    .as_array()?
                    .iter()
                    .map(|p| {
                        let p = p.as_str().unwrap();
                        match files.iter().find(|f| f.0 == p) {
                            Some(f) if !gone.iter().any(|g| g == p) => record(p, f.1),
                            _ => json!({"path": p, "code": 408}),
                        }
                    })
                    .collect();
                Some(Ok(json!({ "files": records })))
            }
            ("SYNO.FileStation.Delete", "start") => {
                gone = serde_json::from_value(c.params["path"].clone()).unwrap();
                Some(Ok(json!({"taskid": "t"})))
            }
            _ => None,
        })
        .on(
            "SYNO.FileStation.Delete",
            "status",
            json!({"finished": true}),
        )
        .on(
            "SYNO.FileStation.List",
            "list",
            json!({"files": [record("/d/sub/x", Some(1))], "total": 1}),
        )
        .on("SYNO.FileStation.Download", "download", json!("hello"))
        .on("SYNO.FileStation.Upload", "upload", json!({}))
}

fn exec(ctx: &Ctx, command: Command) -> Result<Outcome> {
    run(ctx, &Args { command })
}

fn rm_args(paths: &[&str]) -> Command {
    Command::Rm {
        paths: paths.iter().map(|p| p.to_string()).collect(),
    }
}

#[test]
fn deleting_needs_confirmation_and_spares_shared_folders() {
    let dsm = nas(&[("/d/a", Some(3)), ("/d/sub", None)]);
    let mut ctx = dsm.ctx();
    let e = exec(&ctx, rm_args(&["/d/a", "/d/sub/"])).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("/d/a    3 bytes"), "{e}");
    assert!(e.to_string().contains("folder with 1 entries"), "{e}");
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    for bad in [&["/d/a", "/d"][..], &["/d/a", "/d/missing"], &["/d/../x/y"]] {
        assert!(exec(&ctx, rm_args(bad)).is_err());
        assert!(dsm.writes().is_empty());
    }
    exec(&ctx, rm_args(&["/d/a", "/d/sub"])).unwrap();
    let writes = dsm.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].params["path"], json!(["/d/a", "/d/sub"]));
}

#[test]
fn a_download_never_replaces_a_file_unasked() {
    let dsm = nas(&[("/d/a.txt", Some(5)), ("/d/short", Some(9))]);
    let ctx = dsm.ctx();
    let folder = tempfile::tempdir().unwrap();
    let get = |path: &str, force| Command::Get {
        path: path.into(),
        output: Some(folder.path().to_path_buf()),
        force,
    };
    let file = folder.path().join("a.txt");
    exec(&ctx, get("/d/a.txt", false)).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");
    std::fs::write(&file, "mine").unwrap();
    assert!(exec(&ctx, get("/d/a.txt", false)).is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    exec(&ctx, get("/d/a.txt", true)).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");
    assert!(exec(&ctx, get("/d/short", false)).is_err());
    let names: Vec<_> = std::fs::read_dir(folder.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["a.txt"]);
    assert!(dsm.writes().is_empty());
}

#[test]
fn a_file_that_appears_during_the_download_is_kept() {
    let folder = tempfile::tempdir().unwrap();
    let target = folder.path().join("a");
    let (partial, file) = Partial::create(&target).unwrap();
    drop(file);
    std::fs::write(&target, "mine").unwrap();
    assert!(partial.finish(&target, false).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "mine");
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[test]
fn names_from_the_nas_do_not_choose_a_local_folder() {
    for name in [
        "", "..", "a\\b", "c:x", "a:stream", "NUL", "com1.txt", "a.", "a\nb", "CON .txt",
    ] {
        assert!(!is_plain_name(name), "{name:?}");
        assert!(target(&format!("/d/{name}"), None).is_err());
    }
    for name in ["a.txt", "硬碟 1", ".profile", "common", "com12", "硬x"] {
        assert!(is_plain_name(name), "{name:?}");
    }
}

#[test]
fn an_upload_replaces_only_after_confirmation() {
    let dsm = nas(&[("/d", None), ("/d/a.txt", Some(5)), ("/d/new", Some(5))]);
    let mut ctx = dsm.ctx();
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a.txt");
    std::fs::write(&file, "hello").unwrap();
    let put = |overwrite| Command::Put {
        file: file.clone(),
        folder: "/d/".into(),
        overwrite,
    };
    assert_eq!(exec(&ctx, put(false)).unwrap_err().exit_code(), 1);
    assert_eq!(exec(&ctx, put(true)).unwrap_err().exit_code(), 3);
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    exec(&ctx, put(true)).unwrap();
    assert_eq!(dsm.writes()[0].params["overwrite"], true);
    assert_eq!(dsm.uploads()[0].body, b"hello");
}
