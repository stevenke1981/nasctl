//! The DSM Web API as the commands see it.

pub mod http;
pub mod link;
pub mod origin;
pub mod signin;
pub mod state;
pub mod tls;
pub mod wire;

use crate::error::{Error, Result};
use crate::secret::Secret;
use serde_json::{Map, Value};
use std::io::{Read, Write};

/// Whether a call changes the NAS. Stated at every call site, so that a read-only connection
/// (`--dry-run`, MCP) can refuse writes no matter which command sends them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub api: String,
    pub method: String,
    /// `None`: the highest version this NAS offers.
    pub version: Option<u32>,
    pub params: Map<String, Value>,
    pub effect: Effect,
    pub timeout_secs: u64,
}

impl Call {
    pub fn read(api: impl Into<String>, method: impl Into<String>) -> Self {
        Self::new(api.into(), method.into(), Effect::Read)
    }
    pub fn write(api: impl Into<String>, method: impl Into<String>) -> Self {
        Self::new(api.into(), method.into(), Effect::Write)
    }
    fn new(api: String, method: String, effect: Effect) -> Self {
        Call {
            api,
            method,
            version: None,
            params: Map::new(),
            effect,
            timeout_secs: 60,
        }
    }
    pub fn version(mut self, version: u32) -> Self {
        self.version = Some(version);
        self
    }
    /// One parameter as the JSON value DSM is to see. The client encodes it for the API's request
    /// format; a parameter that must be a *string containing JSON* is passed as such a string.
    pub fn arg(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.params.insert(name.into(), value.into());
        self
    }
    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }
    /// `API method`, for messages.
    pub fn label(&self) -> String {
        format!("{} {}", self.api, self.method)
    }
}

/// How this connection is signed in. Never contains a secret.
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub origin: String,
    /// Empty when an existing session is reused and its account is not known.
    pub account: String,
    /// Where the password or the session came from, e.g. `command`, `keyring`, `cached session`.
    pub credential_source: String,
}

/// A signed-in connection to DSM. Implementations sign in on first use.
pub trait Dsm: Send + Sync {
    /// Sends one call and returns the `data` of the answer (`null` when there is none).
    fn call(&self, call: &Call) -> Result<Value>;
    /// Sends a multipart call; the parameters come before the file, as DSM requires.
    fn upload(
        &self,
        call: &Call,
        name: &str,
        size: u64,
        body: Box<dyn Read + Send>,
    ) -> Result<Value>;
    /// Writes the raw answer body to `to` as it arrives and returns its length. Also for DSM's
    /// text streams. A JSON error answer is an `Err`.
    fn download(&self, call: &Call, to: &mut dyn Write) -> Result<u64>;
    /// A token DSM wants for creating root tasks: the password is asked for again.
    fn confirm_token(&self) -> Result<Secret>;
    fn session(&self) -> Result<SessionInfo>;
}

/// Lets only reads through.
pub struct ReadOnly<D>(pub D);

fn reads_only(call: &Call) -> Result<()> {
    match call.effect {
        Effect::Read => Ok(()),
        Effect::Write => Err(Error::ReadOnly(call.label())),
    }
}

impl<D: Dsm> Dsm for ReadOnly<D> {
    fn call(&self, call: &Call) -> Result<Value> {
        reads_only(call)?;
        self.0.call(call)
    }
    fn upload(&self, call: &Call, _: &str, _: u64, _: Box<dyn Read + Send>) -> Result<Value> {
        Err(Error::ReadOnly(call.label()))
    }
    fn download(&self, call: &Call, to: &mut dyn Write) -> Result<u64> {
        reads_only(call)?;
        self.0.download(call, to)
    }
    fn confirm_token(&self) -> Result<Secret> {
        Err(Error::ReadOnly("a root task".into()))
    }
    fn session(&self) -> Result<SessionInfo> {
        self.0.session()
    }
}

impl<D: Dsm + ?Sized> Dsm for Box<D> {
    fn call(&self, call: &Call) -> Result<Value> {
        (**self).call(call)
    }
    fn upload(&self, c: &Call, n: &str, s: u64, b: Box<dyn Read + Send>) -> Result<Value> {
        (**self).upload(c, n, s, b)
    }
    fn download(&self, call: &Call, to: &mut dyn Write) -> Result<u64> {
        (**self).download(call, to)
    }
    fn confirm_token(&self) -> Result<Secret> {
        (**self).confirm_token()
    }
    fn session(&self) -> Result<SessionInfo> {
        (**self).session()
    }
}
