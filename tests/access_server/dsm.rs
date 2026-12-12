//! DSM's behaviour on top of [`super::Server`]: API list, sign-in and sessions.
use super::{Reply, Request};
use nasctl::credentials::{Found, Provider};
use nasctl::error::Result;
use nasctl::secret::Secret;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const PASSWORD: &str = "p&ss+wörd \"1\"";
pub const CODE: &str = "123456";

/// What the imitated DSM knows. Tests change it while the server runs.
pub struct Dsm {
    pub sessions: Vec<String>,
    pub signed_out: Vec<String>,
    pub two_step: bool,
    pub devices: Vec<String>,
    /// Answers every sign-in with this code.
    pub login_error: Option<i64>,
    /// Answers an API call after the session was checked; `None`: error 103.
    pub api: Api,
    counter: usize,
}

pub type Api = Box<dyn FnMut(&Request) -> Option<Reply> + Send>;
pub type SharedDsm = Arc<Mutex<Dsm>>;

pub fn ok(data: Value) -> Reply {
    Reply::Json(json!({"success": true, "data": data}))
}
pub fn error(code: i64) -> Reply {
    Reply::Json(json!({"error": {"code": code}, "success": false}))
}

impl Dsm {
    pub fn new(api: impl FnMut(&Request) -> Option<Reply> + Send + 'static) -> SharedDsm {
        Arc::new(Mutex::new(Dsm {
            sessions: vec![],
            signed_out: vec![],
            two_step: false,
            devices: vec![],
            login_error: None,
            api: Box::new(api),
            counter: 0,
        }))
    }

    fn login(&mut self, r: &Request) -> Reply {
        assert_eq!(r.method, "POST");
        assert!(r.raw_query.is_empty(), "a sign-in has nothing in the URL");
        assert_eq!(r.param("format"), Some("sid"));
        assert_eq!(r.param("enable_syno_token"), Some("yes"));
        assert!(r.param("session").is_some());
        if let Some(code) = self.login_error {
            return error(code);
        }
        if (r.param("account"), r.param("passwd")) != (Some("ops"), Some(PASSWORD)) {
            return error(400);
        }
        let trusted = r
            .param("device_id")
            .is_some_and(|d| self.devices.iter().any(|known| known == d));
        let mut device = None;
        if self.two_step && !trusted {
            match r.param("otp_code") {
                None => return error(403),
                Some(CODE) => {}
                Some(_) => return error(404),
            }
            if r.param("enable_device_token") == Some("yes") {
                assert!(r.param("device_name").is_some());
                let id = format!("device-{}", self.devices.len());
                self.devices.push(id.clone());
                device = Some(id);
            }
        }
        self.counter += 1;
        let sid = format!("sid-{}-secret", self.counter);
        self.sessions.push(sid.clone());
        let mut data = json!({"sid": sid, "synotoken": token(&sid), "account": "ops"});
        if let Some(id) = device {
            data["did"] = json!(id);
        }
        ok(data)
    }

    pub fn handle(&mut self, r: &Request) -> Reply {
        if r.path == "/webapi/query.cgi" {
            assert!(r.header("cookie").is_none());
            return ok(api_list());
        }
        assert_eq!(r.path, "/webapi/entry.cgi");
        if r.param("api") == Some("SYNO.API.Auth") && r.param("method") == Some("login") {
            return self.login(r);
        }
        let cookie = r.header("cookie").and_then(|c| c.strip_prefix("id="));
        let sid = r.param("_sid").or(cookie).unwrap_or_default().to_string();
        let in_url = r.query.iter().find(|(k, _)| k == "SynoToken");
        let given = match r.method.as_str() {
            "GET" => r.header("x-syno-token"),
            _ => in_url.map(|(_, v)| v.as_str()),
        };
        if !self.sessions.contains(&sid) || given != Some(&token(&sid)) {
            return error(119);
        }
        if r.param("method") == Some("logout") {
            self.sessions.retain(|s| *s != sid);
            self.signed_out.push(sid);
            return ok(Value::Null);
        }
        (self.api)(r).unwrap_or_else(|| error(103))
    }
}

fn token(sid: &str) -> String {
    format!("token+{sid}")
}

fn api_list() -> Value {
    let api = |min, max, json: bool| {
        let mut v = json!({"path": "entry.cgi", "minVersion": min, "maxVersion": max});
        if json {
            v["requestFormat"] = json!("JSON");
        }
        v
    };
    json!({
        "SYNO.API.Auth": api(1, 7, false),
        "SYNO.Core.System": api(1, 3, true),
        "SYNO.Core.User": api(1, 1, true),
        "SYNO.Core.User.PasswordConfirm": api(1, 2, true),
        "SYNO.Core.Group.Member": api(1, 1, true),
        "SYNO.Core.Region.NTP": api(1, 3, true),
        "SYNO.Test.Versions": api(1, 4, true),
        "SYNO.FileStation.Upload": api(2, 3, false),
        "SYNO.FileStation.Download": api(1, 2, false),
    })
}

pub fn handler(dsm: &SharedDsm) -> super::Handler {
    let dsm = dsm.clone();
    Box::new(move |r| dsm.lock().unwrap_or_else(|e| e.into_inner()).handle(r))
}

/// Fixed credentials that count how often they are asked for.
#[derive(Clone)]
pub struct Creds {
    pub password: &'static str,
    pub code: &'static str,
    pub asked: Arc<AtomicUsize>,
}

impl Creds {
    pub fn right() -> Self {
        Creds {
            password: PASSWORD,
            code: CODE,
            asked: Arc::default(),
        }
    }
    pub fn wrong() -> Self {
        Creds {
            password: "hunter2",
            ..Self::right()
        }
    }
}

impl Provider for Creds {
    fn known_account(&self) -> Option<String> {
        Some("ops".into())
    }
    fn account(&self) -> Result<String> {
        Ok("ops".into())
    }
    fn password(&self, account: &str) -> Result<Found> {
        assert_eq!(account, "ops");
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(Found {
            value: Secret::new(self.password),
            source: "test",
        })
    }
    fn otp(&self) -> Result<Secret> {
        Ok(Secret::new(self.code))
    }
}
