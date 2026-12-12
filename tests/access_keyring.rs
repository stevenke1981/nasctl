//! Storing and deleting the password, with a credential store in memory.
mod access_server;

use access_server::dsm::{Dsm, PASSWORD, SharedDsm, handler, ok};
use access_server::{Server, dsm::CODE};
use nasctl::commands::access::{Surroundings, login, logout, setup};
use nasctl::config::{Config, Source};
use nasctl::context::Ctx;
use nasctl::credentials::{Environment, vault::Vault};
use nasctl::dsm::state::StateDir;
use nasctl::error::Result;
use nasctl::secret::Secret;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
struct Memory(Mutex<HashMap<(String, String), Secret>>);

fn key(service: &str, account: &str) -> (String, String) {
    (service.into(), account.into())
}

impl Vault for Memory {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>> {
        Ok(self.0.lock().unwrap().get(&key(service, account)).cloned())
    }
    fn set(&self, service: &str, account: &str, password: &Secret) -> Result<()> {
        let mut all = self.0.lock().unwrap();
        all.insert(key(service, account), password.clone());
        Ok(())
    }
    fn delete(&self, service: &str, account: &str) -> Result<bool> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(&key(service, account))
            .is_some())
    }
}

struct Case {
    dir: TempDir,
    dsm: SharedDsm,
    server: Server,
    vault: Arc<Memory>,
}

impl Case {
    fn new() -> Self {
        let dsm = Dsm::new(|_| Some(ok(json!(null))));
        Case {
            dir: tempfile::tempdir().unwrap(),
            server: Server::http(handler(&dsm)),
            dsm,
            vault: Arc::default(),
        }
    }
    fn around(&self, password: Option<&str>) -> Surroundings {
        Surroundings {
            environment: Environment {
                username: None,
                password: password.map(Secret::new),
            },
            vault: self.vault.clone(),
            state: StateDir::new(self.dir.path()),
        }
    }
    fn ctx(&self) -> Ctx {
        let file = self.dir.path().join("config.toml");
        Ctx::new(Config::load_or_new(Some(&file)).unwrap(), false, true).unwrap()
    }
    fn stored(&self) -> Option<String> {
        let found = self.vault.get("nasctl", "ops").unwrap();
        found.map(|s| s.expose().to_string())
    }
}

#[test]
fn setup_stores_the_password_only_after_it_worked() {
    let case = Case::new();
    let args = setup::Args {
        origin: vec![case.server.origin.clone()],
        username: Some("ops".into()),
        keyring: true,
        ..Default::default()
    };
    let run = |password| setup::run_with(&case.ctx(), &args, &case.around(password));
    assert_eq!(run(None).unwrap_err().exit_code(), 3);
    assert_eq!(run(Some("hunter2")).unwrap_err().exit_code(), 4);
    assert_eq!(case.stored(), None);
    assert!(!case.ctx().config.file.exists());
    assert_eq!(case.server.count("Auth login"), 1);

    run(Some(PASSWORD)).unwrap();
    assert_eq!(case.stored().as_deref(), Some(PASSWORD));
    assert_eq!(case.ctx().config.auth.source, Source::Keyring);
    let text = std::fs::read_to_string(&case.ctx().config.file).unwrap();
    assert!(!text.contains("p&ss"), "{text}");
    // Running it again uses the stored one.
    run(None).unwrap();
}

#[test]
fn login_saves_and_logout_forgets() {
    let case = Case::new();
    let mut ctx = case.ctx();
    ctx.config.nas.origins = vec![case.server.origin.clone()];
    ctx.config.auth.username = "ops".into();
    ctx.config.auth.otp_command = if cfg!(windows) {
        vec!["cmd".into(), "/C".into(), format!("echo {CODE}")]
    } else {
        vec!["echo".into(), CODE.into()]
    };
    case.dsm.lock().unwrap().two_step = true;
    let args = login::Args {
        save: true,
        trust_device: true,
    };
    let o = login::run_with(&ctx, &args, &case.around(Some(PASSWORD))).unwrap();
    assert_eq!(o.data["trusted_device"], true);
    assert_eq!(case.stored().as_deref(), Some(PASSWORD));
    let state = StateDir::new(case.dir.path());
    assert!(state.session().is_some());
    assert!(!format!("{o:?}").contains("p&ss"));

    let forget = logout::Args { forget: true };
    let o = logout::run_with(&ctx, &forget, &case.around(None)).unwrap();
    assert_eq!((o.exit, &o.data["password_deleted"]), (0, &json!(true)));
    assert_eq!(case.stored(), None);
    assert_eq!(state.session(), None);
    assert_eq!(state.device(&case.server.origin, "ops"), None);
    assert!(case.dsm.lock().unwrap().sessions.is_empty());
}
