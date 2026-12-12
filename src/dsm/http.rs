//! The HTTPS implementation of [`super::Dsm`]. Owned by the core work package.
use super::{Call, Dsm, SessionInfo};
use crate::config::Config;
use crate::error::{Error, Result};
use crate::secret::Secret;
use serde_json::Value;
use std::io::{Read, Write};

pub struct HttpDsm {}

impl HttpDsm {
    /// Does not connect yet.
    pub fn new(_config: &Config, _no_input: bool) -> Result<Self> {
        Ok(HttpDsm {})
    }
}

fn todo<T>() -> Result<T> {
    Err(Error::failed("not implemented yet"))
}

impl Dsm for HttpDsm {
    fn call(&self, _: &Call) -> Result<Value> {
        todo()
    }
    fn upload(&self, _: &Call, _: &str, _: u64, _: Box<dyn Read + Send>) -> Result<Value> {
        todo()
    }
    fn download(&self, _: &Call, _: &mut dyn Write) -> Result<u64> {
        todo()
    }
    fn confirm_token(&self) -> Result<Secret> {
        todo()
    }
    fn session(&self) -> Result<SessionInfo> {
        todo()
    }
}
