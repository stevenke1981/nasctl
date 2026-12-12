//! A DSM made of canned answers for command tests.
use crate::config::Config;
use crate::context::Ctx;
use crate::dsm::{Call, Dsm, Effect, SessionInfo};
use crate::error::{Error, Result};
use crate::root::{RootJob, RootOutput, RootRunner};
use crate::secret::Secret;
use serde_json::Value;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

type Handler = Box<dyn FnMut(&Call) -> Option<Result<Value>> + Send>;

/// Answers come from the handlers, newest first; a call nobody answers gets DSM error 102.
/// Clones share their state, so a test keeps one to look at the calls afterwards.
#[derive(Clone, Default)]
pub struct FakeDsm {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    handlers: Vec<Handler>,
    calls: Vec<Call>,
    uploads: Vec<Upload>,
}

#[derive(Debug, Clone)]
pub struct Upload {
    pub call: Call,
    pub name: String,
    pub body: Vec<u8>,
}

impl FakeDsm {
    pub fn new() -> Self {
        Self::default()
    }
    /// Always answers `api method` with `data`.
    pub fn on(self, api: &'static str, method: &'static str, data: Value) -> Self {
        self.handle(move |c| (c.api == api && c.method == method).then(|| Ok(data.clone())))
    }
    /// Always answers `api method` with a DSM error.
    pub fn fails(self, api: &'static str, method: &'static str, code: i64) -> Self {
        self.handle(move |c| (c.api == api && c.method == method).then(|| Err(dsm_error(c, code))))
    }
    /// For answers that depend on the parameters or on earlier calls.
    pub fn handle(self, f: impl FnMut(&Call) -> Option<Result<Value>> + Send + 'static) -> Self {
        self.inner.lock().unwrap().handlers.push(Box::new(f));
        self
    }
    /// Every call so far, in order, uploads and downloads included.
    pub fn calls(&self) -> Vec<Call> {
        self.inner.lock().unwrap().calls.clone()
    }
    /// The calls that change the NAS.
    pub fn writes(&self) -> Vec<Call> {
        let mut calls = self.calls();
        calls.retain(|c| c.effect == Effect::Write);
        calls
    }
    pub fn uploads(&self) -> Vec<Upload> {
        self.inner.lock().unwrap().uploads.clone()
    }
    /// A context that uses this DSM, asks nothing and confirms nothing.
    pub fn ctx(&self) -> Ctx {
        Ctx {
            config: Config::default(),
            yes: false,
            no_input: true,
            dsm: Box::new(self.clone()),
            root: Box::new(FakeRoot::new(|job| {
                panic!("unexpected root script {}", job.label)
            })),
        }
    }
}

pub fn dsm_error(call: &Call, code: i64) -> Error {
    Error::Dsm {
        api: call.api.clone(),
        method: call.method.clone(),
        code,
        details: Value::Null,
    }
}

impl Dsm for FakeDsm {
    fn call(&self, call: &Call) -> Result<Value> {
        let mut inner = self.inner.lock().unwrap();
        inner.calls.push(call.clone());
        let mut handlers = inner.handlers.iter_mut().rev();
        handlers
            .find_map(|h| h(call))
            .unwrap_or_else(|| Err(dsm_error(call, 102)))
    }
    fn upload(
        &self,
        call: &Call,
        name: &str,
        size: u64,
        mut body: Box<dyn Read + Send>,
    ) -> Result<Value> {
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes)?;
        assert_eq!(bytes.len() as u64, size, "announced upload size");
        self.inner.lock().unwrap().uploads.push(Upload {
            call: call.clone(),
            name: name.to_string(),
            body: bytes,
        });
        self.call(call)
    }
    /// A string answer is written as it is, anything else as JSON text.
    fn download(&self, call: &Call, to: &mut dyn Write) -> Result<u64> {
        let body = match self.call(call)? {
            Value::String(s) => s,
            v => v.to_string(),
        };
        to.write_all(body.as_bytes())?;
        Ok(body.len() as u64)
    }
    fn confirm_token(&self) -> Result<Secret> {
        Ok(Secret::new("confirm-token"))
    }
    fn session(&self) -> Result<SessionInfo> {
        Ok(SessionInfo {
            origin: "https://192.0.2.10:5001".into(),
            account: "ops".into(),
            credential_source: "test".into(),
        })
    }
}

type Script = Box<dyn Fn(&RootJob) -> Result<RootOutput> + Send + Sync>;

/// Runs a closure instead of a script on the NAS.
pub struct FakeRoot(Script);

impl FakeRoot {
    pub fn new(f: impl Fn(&RootJob) -> Result<RootOutput> + Send + Sync + 'static) -> Self {
        FakeRoot(Box::new(f))
    }
}

impl RootRunner for FakeRoot {
    fn run(&self, _: &dyn Dsm, _: &Config, job: &RootJob) -> Result<RootOutput> {
        (self.0)(job)
    }
}
