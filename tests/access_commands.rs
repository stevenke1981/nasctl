//! The commands as a user runs them: exit status, output, files.
mod access_server;

use access_server::dsm::{Dsm, PASSWORD, SharedDsm, handler, ok};
use access_server::{Identity, Request, Server};
use nasctl::config::{Config, Source};
use nasctl::dsm::state::StateDir;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tempfile::TempDir;

struct Env {
    dir: TempDir,
    config: PathBuf,
    password: Option<&'static str>,
}

struct Ran {
    exit: i32,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}{}", self.out, self.err))
    }
}

impl Env {
    /// The keyring service is unique, so that no test sees a real stored password.
    fn new(origins: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let service = format!("nasctl-test-{}", dir.path().display()).replace('\\', "/");
        let mut text = format!("[auth]\nkeyring_service = '{service}'\n");
        if !origins.is_empty() {
            text += &format!("username = 'ops'\n[nas]\norigins = {origins:?}\n");
        }
        std::fs::write(&config, text).unwrap();
        Env {
            dir,
            config,
            password: Some(PASSWORD),
        }
    }
    fn state(&self) -> StateDir {
        StateDir::new(self.dir.path().join("state"))
    }
    fn run(&self, args: &[&str]) -> Ran {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nasctl"));
        command
            .args(args)
            .env("NASCTL_CONFIG", &self.config)
            .env("NASCTL_STATE_DIR", self.dir.path().join("state"))
            .env_remove("NASCTL_USERNAME")
            .env_remove("NASCTL_PASSWORD")
            // Neither may be used for DSM.
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .stdin(Stdio::null());
        if let Some(p) = self.password {
            command.env("NASCTL_PASSWORD", p);
        }
        let out = command.output().unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        let ran = Ran {
            exit: out.status.code().unwrap(),
            out: text(out.stdout),
            err: text(out.stderr),
        };
        for shown in [&ran.out, &ran.err] {
            for secret in [PASSWORD, "hunter2", "-secret"] {
                assert!(!shown.contains(secret), "a secret is shown: {shown}");
            }
        }
        ran
    }
}

fn healthy(r: &Request) -> Option<access_server::Reply> {
    let user = json!({"users": [{"name": "ops", "2fa_status": true}]});
    Some(ok(match r.param("api").unwrap() {
        "SYNO.Core.System" => json!({"firmware_ver": "DSM 7.3.2-86009 Update 4"}),
        "SYNO.Core.Group.Member" | "SYNO.Core.User" => user,
        "SYNO.Core.Region.NTP" => {
            let now = std::time::SystemTime::now();
            let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
            json!({"timestamp": now.as_secs()})
        }
        _ => return None,
    }))
}

fn https(dsm: &SharedDsm) -> Server {
    Server::https(&Identity::new(), handler(dsm))
}

#[test]
fn setup_signs_in_once_and_then_writes_the_configuration() {
    let dsm = Dsm::new(healthy);
    let server = https(&dsm);
    let env = Env::new(&[]);
    let before = std::fs::read_to_string(&env.config).unwrap();
    let args = [
        "setup",
        "--origin",
        &server.origin,
        "--username",
        "ops",
        "--env",
        "--allow-network",
        "192.0.2.0/24",
        "--stage-dir",
        "/docker/.nasctl",
    ];
    // A rejected password changes nothing.
    dsm.lock().unwrap().login_error = Some(400);
    assert_eq!(env.run(&args).exit, 4);
    assert_eq!(std::fs::read_to_string(&env.config).unwrap(), before);
    assert_eq!(server.count("Auth login"), 1);

    dsm.lock().unwrap().login_error = None;
    let ran = env.run(&args);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert_eq!(server.count("Auth login"), 2);
    assert!(dsm.lock().unwrap().sessions.is_empty(), "signed out again");
    let config = Config::load(Some(&env.config)).unwrap();
    assert_eq!(config.nas.origins, [server.origin.as_str()]);
    assert_eq!(config.nas.allowed_networks, ["192.0.2.0/24"]);
    assert_eq!(config.auth.source, Source::Env);
    assert_eq!(config.deploy.stage_dir, "/docker/.nasctl");
    assert!(
        config.auth.keyring_service.starts_with("nasctl-test-"),
        "kept"
    );
}

#[test]
fn setup_lists_everything_that_is_missing() {
    let mut env = Env::new(&[]);
    env.password = None;
    let ran = env.run(&["setup", "--json"]);
    assert_eq!(ran.exit, 3);
    let missing = &ran.json()["error"]["missing"];
    assert_eq!(*missing, json!(["origin", "username", "password"]));
    let ran = env.run(&["setup", "--origin", "nas", "--username", "ops", "--env"]);
    assert_eq!(ran.exit, 3, "{}", ran.err);
    env.password = Some(PASSWORD);
    let ran = env.run(&["setup", "--origin", "nas", "--username", "ops", "--env"]);
    assert_eq!(ran.exit, 2, "{}", ran.err);
}

#[test]
fn setup_creates_a_file_that_was_named() {
    let dsm = Dsm::new(healthy);
    let server = https(&dsm);
    let env = Env::new(&[]);
    let file = env.dir.path().join("new").join("my.toml");
    let name = file.to_str().unwrap();
    assert_eq!(env.run(&["--config", name, "whoami"]).exit, 2);
    let ran = env.run(&[
        "--config",
        name,
        "setup",
        "--origin",
        &server.origin,
        "--username",
        "ops",
        "--env",
    ]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert_eq!(Config::load(Some(&file)).unwrap().auth.username, "ops");
}

#[test]
fn login_keeps_a_session_until_logout() {
    let dsm = Dsm::new(healthy);
    let server = https(&dsm);
    let mut env = Env::new(&[&server.origin]);
    let ran = env.run(&["login"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert!(ran.err.contains("trusting its certificate"), "{}", ran.err);
    env.password = None;
    let ran = env.run(&["whoami", "--json"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert_eq!(ran.json()["credential_source"], "cached session");
    assert!(!ran.err.contains("trusting"), "{}", ran.err);
    let ran = env.run(&["api", "SYNO.Core.System", "info", "--version", "1"]);
    assert!(ran.out.contains("firmware_ver"), "{}", ran.err);
    assert_eq!(server.count("Auth login"), 1);

    let ran = env.run(&["logout", "--json"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert_eq!(ran.json()["signed_out"], true);
    assert!(dsm.lock().unwrap().sessions.is_empty());
    assert_eq!(env.run(&["whoami"]).exit, 3, "no password any more");
    assert_eq!(env.run(&["logout"]).exit, 0);
}

#[test]
fn a_changed_certificate_is_exit_status_7_until_it_is_reset() {
    let dsm = Dsm::new(healthy);
    let server = https(&dsm);
    let env = Env::new(&[&server.origin]);
    assert_eq!(env.run(&["login"]).exit, 0);
    let new = Identity::new();
    server.become_(&new);
    let before = server.requests().len();
    let ran = env.run(&["whoami", "--json"]);
    assert_eq!(ran.exit, 7);
    assert_eq!(ran.json()["error"]["kind"], "certificate_changed");
    let ran = env.run(&["doctor"]);
    assert_eq!(ran.exit, 1);
    assert!(ran.out.contains("trust --reset"), "{}", ran.out);
    assert_eq!(env.run(&["logout"]).exit, 1, "DSM could not be told");
    assert_eq!(server.requests().len(), before, "something was sent");

    assert_eq!(env.run(&["trust", "--reset", &server.origin]).exit, 0);
    assert_eq!(env.run(&["whoami"]).exit, 0);
    assert_eq!(
        env.state().pins().unwrap()[&server.origin].sha256,
        new.fingerprint
    );
    assert!(env.run(&["trust"]).out.contains(&new.fingerprint));
}

#[test]
fn doctor_tries_a_wrong_password_once() {
    let dsm = Dsm::new(healthy);
    let server = https(&dsm);
    let mut env = Env::new(&[&server.origin]);
    env.password = Some("hunter2");
    let ran = env.run(&["doctor", "--json"]);
    assert_eq!(ran.exit, 1);
    let result = ran.json();
    let checks = result["checks"].as_array().unwrap();
    let level = |name: &str| {
        let c = checks.iter().find(|c| c["check"] == name).unwrap();
        c["result"].as_str().unwrap().to_string()
    };
    assert_eq!(level("certificate"), "pass");
    assert_eq!(level("sign-in"), "fail");
    assert_eq!(level("clock"), "skip");
    assert_eq!(server.count("Auth login"), 1);

    env.password = Some(PASSWORD);
    let ran = env.run(&["doctor"]);
    for name in ["sign-in", "administrator", "2-step verification", "clock"] {
        let line = ran.out.lines().find(|l| l.starts_with(name)).unwrap();
        assert!(line.contains("pass"), "{line}");
    }
}

#[test]
fn an_unencrypted_address_is_used_with_a_warning() {
    let dsm = Dsm::new(healthy);
    let server = Server::http(handler(&dsm));
    let ran = Env::new(&[&server.origin]).run(&["whoami"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert!(ran.err.contains("not encrypted"), "{}", ran.err);
}

#[test]
fn api_refuses_unknown_methods_and_unconfirmed_writes() {
    let dsm = Dsm::new(|_| Some(ok(json!(null))));
    let server = https(&dsm);
    let env = Env::new(&[&server.origin]);
    assert_eq!(env.run(&["api", "SYNO.Core.System", "reboot"]).exit, 2);
    assert_eq!(
        env.run(&["api", "SYNO.Core.System", "reboot", "--write"])
            .exit,
        3
    );
    assert!(server.requests().is_empty());
    let ran = env.run(&["--yes", "api", "SYNO.Core.System", "reboot", "--write"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert_eq!(server.count("System reboot"), 1);
}

#[test]
fn config_commands_need_no_nas() {
    let env = Env::new(&[]);
    let ran = env.run(&["config", "path"]);
    assert_eq!(ran.out.trim(), env.config.display().to_string());
    assert_eq!(env.run(&["config", "init"]).exit, 1);
    assert_eq!(env.run(&["config", "init", "--force"]).exit, 0);
    assert!(
        env.run(&["config", "show"])
            .out
            .contains("connect_timeout_secs = 3")
    );
}
