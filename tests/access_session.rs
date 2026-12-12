//! Sign-in, sessions and what is sent more than once.
mod access_server;

use access_server::dsm::{Creds, Dsm, SharedDsm, error, handler, ok};
use access_server::{Reply, Server};
use nasctl::config::Config;
use nasctl::dsm::http::HttpDsm;
use nasctl::dsm::state::StateDir;
use nasctl::dsm::{Call, Dsm as _};
use nasctl::error::Error;
use serde_json::json;
use std::sync::atomic::Ordering;
use tempfile::TempDir;

struct Setup {
    dir: TempDir,
    dsm: SharedDsm,
    server: Server,
}

impl Setup {
    fn new(dsm: SharedDsm) -> Self {
        Setup {
            dir: tempfile::tempdir().unwrap(),
            server: Server::http(handler(&dsm)),
            dsm,
        }
    }
    fn echo() -> Self {
        Self::new(Dsm::new(|_| Some(ok(json!("fine")))))
    }
    fn state(&self) -> StateDir {
        StateDir::new(self.dir.path())
    }
    fn client(&self, creds: &Creds) -> HttpDsm {
        self.client_with(creds, |_| {})
    }
    fn client_with(&self, creds: &Creds, change: impl FnOnce(&mut Config)) -> HttpDsm {
        let mut config = Config::default();
        config.nas.origins = vec![self.server.origin.clone()];
        change(&mut config);
        HttpDsm::with(&config, Box::new(creds.clone()), Some(self.state()))
    }
    fn logins(&self) -> usize {
        self.server.count("Auth login")
    }
}

fn info() -> Call {
    Call::read("SYNO.Core.System", "info").version(1)
}
fn set() -> Call {
    Call::write("SYNO.Core.System", "set").version(1)
}

#[test]
fn a_session_is_used_for_all_calls_and_signed_out_at_the_end() {
    let s = Setup::echo();
    let nas = s.client(&Creds::right());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| nas.call(&info()).unwrap());
        }
    });
    let shown = nas.session().unwrap();
    assert_eq!(
        (shown.account.as_str(), shown.credential_source.as_str()),
        ("ops", "test")
    );
    assert_eq!(s.logins(), 1);
    assert_eq!(s.server.count("SYNO.API.Info"), 1, "the API list is cached");
    drop(nas);
    let dsm = s.dsm.lock().unwrap();
    assert!(dsm.sessions.is_empty());
    assert_eq!(dsm.signed_out.len(), 1);
    assert_eq!(s.state().session(), None);
}

#[test]
fn a_rejected_password_is_sent_once() {
    for (code, exit) in [(None, 4), (Some(401), 4), (Some(407), 5), (Some(408), 4)] {
        let s = Setup::echo();
        s.dsm.lock().unwrap().login_error = code;
        let creds = Creds::wrong();
        let nas = s.client(&creds);
        for _ in 0..3 {
            let e = nas.call(&info()).unwrap_err();
            assert_eq!(e.exit_code(), exit, "{e}");
            assert!(!format!("{e} {e:?}").contains("hunter2"));
        }
        assert_eq!(nas.session().unwrap_err().exit_code(), exit);
        assert_eq!(nas.confirm_token().unwrap_err().exit_code(), exit);
        assert_eq!(nas.sign_in(true).unwrap_err().exit_code(), exit);
        assert_eq!(s.logins(), 1);
        assert_eq!(creds.asked.load(Ordering::SeqCst), 1);
        drop(nas);
        assert_eq!(s.server.count("logout"), 0);
    }
}

#[test]
fn dsm_after_an_update_is_not_ready_and_not_a_rejection() {
    let s = Setup::echo();
    let nas = s.client(&Creds::right());
    for code in [498, 499, 499, 499, 499] {
        s.dsm.lock().unwrap().login_error = Some(code);
        assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 6);
    }
    s.dsm.lock().unwrap().login_error = None;
    nas.call(&info()).unwrap();
}

#[test]
fn unanswered_sign_ins_are_limited() {
    let s = Setup::echo();
    let mut dsm = handler(&s.dsm);
    let server = Server::http(Box::new(move |r| match r.param("method") {
        Some("login") => Reply::Hangup,
        _ => dsm(r),
    }));
    let mut config = Config::default();
    config.nas.origins = vec![server.origin.clone()];
    let nas = HttpDsm::with(&config, Box::new(Creds::right()), Some(s.state()));
    for _ in 0..6 {
        assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 6);
    }
    assert_eq!(server.count("Auth login"), 3);
}

#[test]
fn the_two_step_code_is_sent_once_and_a_trusted_device_needs_none() {
    let s = Setup::echo();
    s.dsm.lock().unwrap().two_step = true;
    let wrong = Creds {
        code: "000000",
        ..Creds::right()
    };
    let nas = s.client(&wrong);
    assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 4);
    assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 4);
    assert_eq!(s.logins(), 2, "without and with the code");

    let trust = |c: &mut Config| c.session.trust_device = true;
    s.client_with(&Creds::right(), trust).call(&info()).unwrap();
    assert_eq!(s.logins(), 4);
    assert!(s.state().device(&s.server.origin, "ops").is_some());
    // From now on the stored token is enough, also without asking for trust again.
    s.client(&wrong).call(&info()).unwrap();
    assert_eq!(s.logins(), 5);

    // DSM forgot the device: the code is needed again and a new token is stored.
    s.dsm.lock().unwrap().devices = vec!["other".into()];
    s.client_with(&Creds::right(), trust).call(&info()).unwrap();
    assert_eq!(s.logins(), 7);
    s.client(&wrong).call(&info()).unwrap();
}

#[test]
fn a_kept_session_is_reused_and_replaced_once_when_it_expired() {
    let s = Setup::echo();
    let creds = Creds::right();
    s.client(&creds).sign_in(true).unwrap();
    assert_eq!(s.dsm.lock().unwrap().sessions.len(), 1, "not signed out");

    let nas = s.client(&creds);
    nas.call(&info()).unwrap();
    assert_eq!(nas.session().unwrap().credential_source, "cached session");
    drop(nas);
    assert_eq!(s.logins(), 1);
    assert_eq!(s.dsm.lock().unwrap().sessions.len(), 1, "still kept");

    s.dsm.lock().unwrap().sessions.clear();
    let nas = s.client(&creds);
    assert_eq!(
        nas.call(&set()).unwrap(),
        json!("fine"),
        "repeated with a new session"
    );
    assert_eq!(s.logins(), 2);
    drop(nas);
    let kept = s.state().session().unwrap();
    assert_eq!(
        s.dsm.lock().unwrap().sessions,
        [kept.sid.expose()],
        "the new one is kept"
    );

    // `session` must not call an expired session valid.
    s.dsm.lock().unwrap().sessions.clear();
    let e = s.client(&Creds::wrong()).session().unwrap_err();
    assert_eq!(e.exit_code(), 4);
}

#[test]
fn a_kept_session_of_another_account_or_address_is_not_used() {
    let s = Setup::echo();
    s.client(&Creds::right()).sign_in(true).unwrap();
    let mut kept = s.state().session().unwrap();
    let sid = kept.sid.expose().to_string();
    kept.account = "other".into();
    s.state().save_session(&kept).unwrap();
    s.client(&Creds::right()).call(&info()).unwrap();
    assert_eq!(s.logins(), 2);
    kept.account = "ops".into();
    kept.origin = "http://192.0.2.10:5000".into();
    s.state().save_session(&kept).unwrap();
    s.client(&Creds::right()).call(&info()).unwrap();
    assert_eq!(s.logins(), 3);
    let calls = s.server.requests();
    assert!(calls.iter().all(|r| r.param("_sid") != Some(&sid)));
}

#[test]
fn a_session_that_dsm_never_accepts_causes_one_new_sign_in() {
    let s = Setup::new(Dsm::new(|_| Some(error(119))));
    let nas = s.client(&Creds::right());
    let e = nas.call(&info()).unwrap_err();
    assert!(matches!(e, Error::Dsm { code: 119, .. }), "{e}");
    assert_eq!(s.logins(), 2);
}

#[test]
fn versions_step_down_only_when_nothing_was_run() {
    let s = Setup::new(Dsm::new(|r| {
        let version: u32 = r.param("version").unwrap().parse().unwrap();
        Some(match (r.param("method").unwrap(), version) {
            ("set", 4) => error(103),
            ("set", 3) => error(104),
            ("set", 2) => ok(json!(2)),
            ("broken", _) => error(120),
            ("get", 4) => error(103),
            _ => error(104),
        })
    }));
    let nas = s.client(&Creds::right());
    let call = |method: &str| Call::write("SYNO.Test.Versions", method);
    assert_eq!(nas.call(&call("set")).unwrap(), json!(2));
    let sent = s.server.count("SYNO.Test.Versions set");
    assert_eq!(sent, 3);
    nas.call(&call("set")).unwrap();
    assert_eq!(s.server.count("SYNO.Test.Versions set"), 4, "remembered");

    nas.call(&call("broken")).unwrap_err();
    assert_eq!(s.server.count("SYNO.Test.Versions broken"), 1);

    let e = nas.call(&call("get")).unwrap_err();
    assert!(matches!(e, Error::Dsm { code: 103, .. }), "{e}");
    assert_eq!(s.server.count("SYNO.Test.Versions get"), 4);

    nas.call(&call("set").version(4)).unwrap_err();
    assert_eq!(
        s.server.count("SYNO.Test.Versions set"),
        5,
        "a fixed version"
    );

    let before = s.server.requests().len();
    let e = nas
        .call(&Call::read("SYNO.Docker.Container", "list"))
        .unwrap_err();
    assert!(e.is_unsupported());
    assert_eq!(s.server.requests().len(), before, "not in the API list");
}

#[test]
fn a_write_is_never_repeated_after_a_broken_connection() {
    for status in [None, Some(502), Some(504)] {
        let s = Setup::new(Dsm::new(move |r| match (r.param("method"), status) {
            (Some("set"), None) => Some(Reply::Hangup),
            (Some("set"), Some(status)) => Some(Reply::Raw {
                status,
                headers: vec![],
                body: b"<html>".to_vec(),
            }),
            _ => Some(ok(json!(1))),
        }));
        let nas = s.client(&Creds::right());
        nas.call(&info()).unwrap();
        let e = nas.call(&set()).unwrap_err();
        assert_eq!(e.exit_code(), 6);
        assert!(e.to_string().contains("not known"), "{e}");
        assert_eq!(s.server.count("System set"), 1);
        // The next call finds the NAS again and uses the same session.
        nas.call(&info()).unwrap();
        assert_eq!(s.logins(), 1);
    }
}

#[test]
fn a_timeout_is_not_repeated() {
    let s = Setup::new(Dsm::new(|r| {
        if r.param("method") == Some("set") {
            std::thread::sleep(std::time::Duration::from_millis(1500));
        }
        Some(ok(json!(1)))
    }));
    let nas = s.client(&Creds::right());
    nas.call(&info()).unwrap();
    let e = nas.call(&set().timeout(1)).unwrap_err();
    assert!(e.to_string().contains("in time"), "{e}");
    assert_eq!((e.exit_code(), s.server.count("System set")), (6, 1));
}

#[test]
fn an_expired_session_is_noticed_before_an_upload() {
    let s = Setup::echo();
    s.client(&Creds::right()).sign_in(true).unwrap();
    s.dsm.lock().unwrap().sessions.clear();
    let nas = s.client(&Creds::right());
    let body = Box::new(std::io::Cursor::new(b"data".to_vec()));
    let call = Call::write("SYNO.FileStation.Upload", "upload");
    nas.upload(&call, "a", 4, body).unwrap();
    assert_eq!(s.server.count("Upload upload"), 1);

    // Too recent to be checked: the body is gone, so this one fails, but not the next.
    s.dsm.lock().unwrap().sessions.clear();
    let body = || Box::new(std::io::Cursor::new(b"data".to_vec()));
    let e = nas.upload(&call, "a", 4, body()).unwrap_err();
    assert!(matches!(e, Error::Dsm { code: 119, .. }), "{e}");
    nas.upload(&call, "a", 4, body()).unwrap();
}

#[test]
fn an_expired_session_is_replaced_for_a_download() {
    let s = Setup::echo();
    let nas = s.client(&Creds::right());
    nas.call(&info()).unwrap();
    s.dsm.lock().unwrap().sessions.clear();
    let mut out = Vec::new();
    nas.download(
        &Call::read("SYNO.FileStation.Download", "download"),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, br#"{"data":"fine","success":true}"#);
    assert_eq!(s.logins(), 2);
}

#[test]
fn the_confirm_token_uses_the_password_once() {
    let answer = |r: &access_server::Request| {
        let right = r.param("password") == Some(&json!(access_server::dsm::PASSWORD).to_string());
        Some(match r.param("method") {
            Some("auth") if right => ok(json!({"SynoConfirmPWToken": "confirmed"})),
            Some("auth") => error(400),
            _ => ok(json!(1)),
        })
    };
    let s = Setup::new(Dsm::new(answer));
    let creds = Creds::right();
    let nas = s.client(&creds);
    assert_eq!(nas.confirm_token().unwrap().expose(), "confirmed");
    assert_eq!(creds.asked.load(Ordering::SeqCst), 1, "asked for once");
    assert_eq!(s.server.count("PasswordConfirm auth v2"), 1);

    // With a kept session the password is seen here for the first time.
    nas.sign_in(true).unwrap();
    let nas = s.client(&Creds::wrong());
    nas.call(&info()).unwrap();
    for _ in 0..2 {
        assert_eq!(nas.confirm_token().unwrap_err().exit_code(), 4);
    }
    assert_eq!(s.server.count("PasswordConfirm auth"), 2);
    nas.call(&info()).expect("the session itself is still fine");
}
