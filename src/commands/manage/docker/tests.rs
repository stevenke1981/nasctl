use super::*;
use crate::testing::FakeDsm;

const COMPOSE: &str = "services:\n  web:\n    environment:\n      DB_PASSWORD: hunter2\n    \
    volumes:\n      - ./data:/data\n      - ./app.conf:/app.conf\n      - ../other:/other\n";

/// One project `app`; `code` is the last line its streams report.
fn nas(code: &'static str) -> FakeDsm {
    let mut status = "STOPPED";
    let mut exists = true;
    let mut folders = vec!["/docker/app".to_string()];
    FakeDsm::new().handle(move |c| {
        Some(Ok(match c.method.as_str() {
            "list" if !exists => json!({}),
            "list" => {
                json!({"u-1": {"name": "app", "status": status, "path": "/volume1/docker/app",
                "share_path": "/docker/app", "containerIds": ["x"]}})
            }
            "get" => json!({"content": COMPOSE, "containers": [{"Env": ["DB_PASSWORD=hunter2"]}]}),
            "getinfo" => {
                let p = c.params["path"][0].as_str().unwrap();
                let code = if folders.iter().any(|f| f == p) {
                    0
                } else {
                    408
                };
                json!({"files": [{"path": p, "isdir": true, "code": code}]})
            }
            "create" => {
                let folder = c.params["folder_path"][0].as_str().unwrap();
                let name = c.params["name"][0].as_str().unwrap();
                folders.push(format!("{folder}/{name}"));
                Value::Null
            }
            "build_stream" | "start_stream" => {
                status = "RUNNING";
                json!(format!("pulling\r\n{code}\n"))
            }
            "delete" => {
                exists = false;
                Value::Null
            }
            _ => return None,
        }))
    })
}

fn exec(ctx: &Ctx, words: &[&str]) -> Result<Outcome> {
    use clap::Parser;
    let cli = crate::cli::Cli::try_parse_from([&["nasctl", "docker"], words].concat()).unwrap();
    crate::commands::run(ctx, &cli.command)
}

#[test]
fn a_missing_package_is_named() {
    let e = exec(&FakeDsm::new().ctx(), &["ps"]).unwrap_err();
    assert!(e.to_string().contains("not installed"), "{e}");
}

#[test]
fn environment_variables_are_not_shown() {
    let dsm = FakeDsm::new().on(
        "SYNO.Docker.Container",
        "list",
        json!({"containers": [{"name": "web", "image": "nginx", "status": "running",
               "Env": ["TOKEN=hunter2"], "Config": {"Env": ["TOKEN=hunter2"]}}]}),
    );
    let o = exec(&dsm.ctx(), &["ps"]).unwrap();
    assert!(!o.data.to_string().contains("hunter2"));
    assert!(o.text.contains("unreadable"), "{}", o.text);
}

#[test]
fn secrets_of_a_compose_file_are_masked_unless_asked_for() {
    let ctx = nas("").ctx();
    let o = exec(&ctx, &["project", "get", "app"]).unwrap();
    assert!(!o.text.contains("hunter2") && !o.data.to_string().contains("hunter2"));
    let o = exec(&ctx, &["project", "get", "app", "--show-secrets"]).unwrap();
    assert!(o.text.contains("hunter2"));
}

#[test]
fn a_build_creates_only_folders_of_the_project() {
    let dsm = nas("Exit Code: 0");
    let mut ctx = dsm.ctx();
    let e = exec(&ctx, &["project", "build", "app"]).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    let o = exec(&ctx, &["project", "build", "app"]).unwrap();
    assert_eq!(o.data["mounts"]["create"], json!(["/docker/app/data"]));
    assert_eq!(
        o.data["mounts"]["missing"],
        json!(["/docker/other", "/docker/app/app.conf"])
    );
    let writes = dsm.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].params["name"], json!(["data"]));
    assert_eq!(writes[1].method, "build_stream");
    assert_eq!(writes[1].params["id"], "u-1");
}

#[test]
fn anything_but_exit_code_0_is_a_failure() {
    for code in ["Exit Code: 1", "Exit Code: x", "done", ""] {
        let ctx = nas(code).ctx();
        assert!(exec(&ctx, &["project", "start", "app"]).is_err(), "{code}");
    }
    let o = exec(&nas("Exit Code: 0").ctx(), &["project", "start", "app"]).unwrap();
    assert_eq!(o.data["project"]["status"], "RUNNING");
}

#[test]
fn deleting_a_project_needs_confirmation() {
    let dsm = nas("");
    let mut ctx = dsm.ctx();
    let e = exec(&ctx, &["project", "delete", "app"]).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    exec(&ctx, &["project", "delete", "app"]).unwrap();
    assert_eq!(dsm.writes()[0].params["id"], "u-1");
}

#[test]
fn log_lines_are_shown_oldest_first() {
    let dsm = FakeDsm::new().on(
        "SYNO.Docker.Container.Log",
        "get",
        json!({"logs": [{"created": "2", "text": "new\u{1b}[2J\n"}, {"created": "1", "text": "old"}]}),
    );
    let o = exec(&dsm.ctx(), &["logs", "web", "--lines", "2"]).unwrap();
    assert_eq!(o.text, "1 old\n2 new\\u{1b}[2J\n");
    assert_eq!(dsm.calls()[0].params["limit"], 2);
}
