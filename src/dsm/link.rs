//! One reachable DSM address: the HTTP client, the API list and single requests.
use super::origin::Origin;
use super::state::StateDir;
use super::tls::{self, PinVerifier};
use super::wire::{self, ApiInfo, dsm_error};
use super::{Call, Effect};
use crate::error::{Error, Result};
use crate::outcome::safe;
use crate::secret::Secret;
use reqwest::blocking::{Client, RequestBuilder, Response, multipart};
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, HeaderValue, LOCATION};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const INFO: &str = "SYNO.API.Info";
/// A handshake of a sleeping NAS takes longer than finding out whether it is there.
const HANDSHAKE: Duration = Duration::from_secs(15);

/// What identifies a session in a request.
#[derive(Clone, Copy)]
pub struct Ticket<'a> {
    pub sid: &'a Secret,
    /// Empty when DSM's CSRF protection is off.
    pub token: &'a Secret,
}

pub struct Link {
    pub origin: Origin,
    address: SocketAddr,
    connect_timeout: Duration,
    pin: Option<(rustls::ClientConfig, Arc<PinVerifier>)>,
    client: Client,
    apis: HashMap<String, ApiInfo>,
    /// Versions that worked, per API and method.
    versions: Mutex<HashMap<(String, String), u32>>,
}

/// A message on stderr that is neither result nor error.
pub fn notice(text: &str) {
    eprintln!("nasctl: {}", safe(text));
}

impl Link {
    /// Uses the first address that accepts a connection. Nothing secret is sent.
    pub fn open(
        origins: &[String],
        timeout: Duration,
        verify: bool,
        state: &StateDir,
    ) -> Result<Link> {
        if origins.is_empty() {
            return Err(Error::need(
                "no NAS address is configured: run `nasctl setup` or set nas.origins",
                &["origin"],
            ));
        }
        let origins: Vec<Origin> = origins
            .iter()
            .map(|o| Origin::parse(o))
            .collect::<Result<_>>()?;
        let mut reasons = Vec::new();
        for origin in origins {
            match origin.reach(timeout) {
                Ok(address) => return Link::connect(origin, address, timeout, verify, state),
                Err(e) => reasons.push(format!("{origin}: {e}")),
            }
        }
        Err(Error::Unreachable(format!(
            "the NAS does not answer ({})",
            reasons.join("; ")
        )))
    }

    fn connect(
        origin: Origin,
        address: SocketAddr,
        timeout: Duration,
        verify: bool,
        state: &StateDir,
    ) -> Result<Link> {
        let pin = if !origin.is_https() {
            notice(&format!(
                "warning: {origin} is not encrypted; the password and all data are readable on \
                 the network"
            ));
            None
        } else if verify {
            None
        } else {
            Some(tls::pinned(pin_for(&origin, address, state)?)?)
        };
        let connect_timeout = timeout.max(HANDSHAKE);
        let client = build_client(&origin, address, connect_timeout, pin.as_ref(), None)?;
        let mut link = Link {
            origin,
            address,
            connect_timeout,
            pin,
            client,
            apis: HashMap::new(),
            versions: Mutex::default(),
        };
        link.apis = link.api_list()?;
        Ok(link)
    }

    fn api_list(&self) -> Result<HashMap<String, ApiInfo>> {
        let query = [
            ("api", INFO),
            ("version", "1"),
            ("method", "query"),
            ("query", "all"),
        ];
        let mut url = self.origin.webapi("query.cgi")?;
        url.set_query(Some(&wire::form(&query)));
        let request = self.client.get(url).timeout(Duration::from_secs(30));
        let answer = self.send(INFO, "query", Effect::Read, request)?;
        let data = wire::envelope(INFO, "query", answer.status().as_u16(), answer)?;
        let entries = data.as_object().into_iter().flatten();
        let apis: HashMap<_, _> = entries
            .filter_map(|(name, v)| Some((name.clone(), ApiInfo::read(v)?)))
            .collect();
        if apis.is_empty() {
            return Err(Error::failed(format!("{} lists no DSM APIs", self.origin)));
        }
        Ok(apis)
    }

    pub fn api(&self, name: &str) -> Option<&ApiInfo> {
        self.apis.get(name)
    }

    /// The versions to try, best first. An API this NAS does not have is error 102.
    pub fn versions(&self, call: &Call) -> Result<Vec<u32>> {
        /// Bounds what a strange answer can cause.
        const MOST: usize = 16;
        let info = self.api(&call.api);
        let info =
            info.ok_or_else(|| dsm_error(&call.api, &call.method, 102, Default::default()))?;
        if let Some(version) = call.version {
            return Ok(vec![version]);
        }
        let known = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (call.api.clone(), call.method.clone());
        let best = known.get(&key).copied().unwrap_or(info.max);
        Ok((info.min..=best).rev().take(MOST).collect())
    }
    pub fn remember(&self, call: &Call, version: u32) {
        if call.version.is_none() {
            let mut known = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
            known.insert((call.api.clone(), call.method.clone()), version);
        }
    }

    /// A form call. `secrets` are parameters that must not be part of a [`Call`].
    pub fn post(
        &self,
        call: &Call,
        version: u32,
        ticket: Option<Ticket>,
        secrets: &[(&str, &Secret)],
    ) -> Result<serde_json::Value> {
        let (info, mut url) = self.target(call)?;
        let mut fields = head(call, version);
        fields.extend(info.encode_all(&call.params));
        for (name, secret) in secrets {
            let value = info.encode(&secret.expose().into()).unwrap_or_default();
            fields.push((name.to_string(), value));
        }
        if let Some(t) = ticket {
            fields.push(("_sid".into(), t.sid.expose().into()));
            add_token(&mut url, t);
        }
        let request = self
            .client
            .post(url)
            .timeout(Duration::from_secs(call.timeout_secs))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(wire::form(&fields));
        let answer = self.send(&call.api, &call.method, call.effect, request)?;
        let status = answer.status().as_u16();
        wire::envelope(&call.api, &call.method, status, answer).map_err(|e| unclear(call.effect, e))
    }

    /// DSM reads a multipart body in order and ignores fields after the file.
    pub fn upload(
        &self,
        call: &Call,
        version: u32,
        ticket: Ticket,
        name: &str,
        size: u64,
        body: Box<dyn Read + Send>,
    ) -> Result<serde_json::Value> {
        /// Slowest transfer that is still waited for, in bytes per second.
        const SLOWEST: u64 = 64 * 1024;
        if name.chars().any(char::is_control) {
            return Err(Error::Usage("a file name with control characters".into()));
        }
        let (info, mut url) = self.target(call)?;
        let mut fields = head(call, version);
        fields.push(("_sid".into(), ticket.sid.expose().into()));
        fields.extend(info.encode_all(&call.params));
        let mut form = multipart::Form::new().percent_encode_noop();
        for (key, value) in fields {
            form = form.text(key, value);
        }
        let part = multipart::Part::reader_with_length(body, size)
            .file_name(name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| Error::failed(wire::root_cause(&e)))?;
        add_token(&mut url, ticket);
        let patience = call.timeout_secs.saturating_add(size / SLOWEST);
        let request = self
            .client
            .post(url)
            .timeout(Duration::from_secs(patience))
            .header(COOKIE, cookie(ticket)?)
            .multipart(form.part("file", part));
        let answer = self.send(&call.api, &call.method, call.effect, request)?;
        let status = answer.status().as_u16();
        wire::envelope(&call.api, &call.method, status, answer).map_err(|e| unclear(call.effect, e))
    }

    /// The timeout applies to the first byte and to each pause, not to the whole transfer.
    pub fn download(
        &self,
        call: &Call,
        version: u32,
        ticket: Ticket,
        to: &mut dyn Write,
    ) -> Result<u64> {
        let (info, mut url) = self.target(call)?;
        let mut fields = head(call, version);
        fields.extend(info.encode_all(&call.params));
        url.set_query(Some(&wire::form(&fields)));
        // The blocking client has an idle timeout only as a setting of the whole client.
        let idle = Some(Duration::from_secs(call.timeout_secs));
        let client = build_client(
            &self.origin,
            self.address,
            self.connect_timeout,
            self.pin.as_ref(),
            idle,
        )?;
        let mut request = client.get(url).header(COOKIE, cookie(ticket)?);
        if !ticket.token.is_empty() {
            request = request.header("X-SYNO-TOKEN", secret_header(ticket.token.expose())?);
        }
        let answer = self.send(&call.api, &call.method, call.effect, request)?;
        let status = answer.status();
        if !status.is_success() {
            let e = wire::envelope(&call.api, &call.method, status.as_u16(), answer).err();
            return Err(e.unwrap_or_else(|| {
                Error::failed(format!("{}: HTTP status {}", call.label(), status.as_u16()))
            }));
        }
        let attachment = answer
            .headers()
            .get(CONTENT_DISPOSITION)
            .is_some_and(|v| v.as_bytes().to_ascii_lowercase().starts_with(b"attachment"));
        wire::copy(&call.api, &call.method, attachment, answer, to)
            .map_err(|e| unclear(call.effect, e))
    }

    fn target(&self, call: &Call) -> Result<(&ApiInfo, reqwest::Url)> {
        let info = self.api(&call.api);
        let info =
            info.ok_or_else(|| dsm_error(&call.api, &call.method, 102, Default::default()))?;
        Ok((info, self.origin.webapi(&info.path)?))
    }

    /// Sends exactly once. Redirects are reported, never followed.
    fn send(
        &self,
        api: &str,
        method: &str,
        effect: Effect,
        request: RequestBuilder,
    ) -> Result<Response> {
        let answer = request.send().map_err(|e| {
            let changed = self.pin.as_ref().and_then(|(_, p)| p.changed(&self.origin));
            changed.unwrap_or_else(|| {
                let why = if e.is_timeout() {
                    "no answer in time".to_string()
                } else {
                    wire::root_cause(&e)
                };
                let shown = format!("{api} {method}: {} does not answer: {why}", self.origin);
                let sent = !e.is_connect();
                let e = Error::Unreachable(shown);
                if sent { unclear(effect, e) } else { e }
            })
        })?;
        let status = answer.status();
        if status.is_redirection() {
            let to = answer
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| reqwest::Url::parse(v).ok())
                .map(|u| u.origin().ascii_serialization());
            return Err(Error::failed(format!(
                "{} redirects to {}; nothing is sent there. Put the final address into \
                 nas.origins",
                self.origin,
                to.as_deref().unwrap_or("another page")
            )));
        }
        // What DSM's web server says while DSM starts or restarts.
        if matches!(status.as_u16(), 502..=504) {
            let e = Error::Unreachable(format!(
                "{api} {method}: DSM is not ready (HTTP status {})",
                status.as_u16()
            ));
            return Err(unclear(effect, e));
        }
        Ok(answer)
    }
}

/// An unused connection is kept this long. `incident fix` takes a firewall change back over the
/// connection that existed before it, and only after several attempts to open a new one.
pub const KEEP_IDLE: Duration = Duration::from_secs(120);

/// Adds to a transport error of a write that its result is unknown.
fn unclear(effect: Effect, e: Error) -> Error {
    match (effect, e) {
        (Effect::Write, Error::Unreachable(text)) => Error::Unreachable(format!(
            "{text}. It is not known whether the change was made; it was not repeated"
        )),
        (_, e) => e,
    }
}

/// The pinned fingerprint of `origin`, learned now when there is none yet.
fn pin_for(origin: &Origin, address: SocketAddr, state: &StateDir) -> Result<String> {
    let name = origin.to_string();
    if let Some(pin) = state.pins()?.get(&name) {
        return Ok(pin.sha256.clone());
    }
    let learned = tls::learn(origin, address, HANDSHAKE)?;
    let pin = state.add_pin(&name, learned)?;
    notice(&format!(
        "first connection to {name}: trusting its certificate from now on. Compare the SHA-256 \
         fingerprint with Control Panel > Security > Certificate: {pin}"
    ));
    Ok(pin)
}

fn build_client(
    origin: &Origin,
    address: SocketAddr,
    connect_timeout: Duration,
    pin: Option<&(rustls::ClientConfig, Arc<PinVerifier>)>,
    idle: Option<Duration>,
) -> Result<Client> {
    // HTTP/1.1, because HTTP/2 allows a server to have a request sent again.
    let mut builder = Client::builder()
        .user_agent(concat!("nasctl/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .http1_only()
        .https_only(origin.is_https())
        .connect_timeout(connect_timeout)
        .pool_idle_timeout(KEEP_IDLE)
        .timeout(idle)
        // The address that was probed, and whose certificate was learned.
        .resolve(origin.host(), address);
    builder = match pin {
        Some((config, _)) => builder.tls_backend_preconfigured(config.clone()),
        None => builder.tls_backend_rustls(),
    };
    builder
        .build()
        .map_err(|e| Error::failed(format!("cannot set up HTTPS: {}", wire::root_cause(&e))))
}

fn head(call: &Call, version: u32) -> Vec<(String, String)> {
    vec![
        ("api".into(), call.api.clone()),
        ("version".into(), version.to_string()),
        ("method".into(), call.method.clone()),
    ]
}

/// DSM accepts the SynoToken of a form call only here and answers 119 otherwise.
fn add_token(url: &mut reqwest::Url, ticket: Ticket) {
    if !ticket.token.is_empty() {
        let query = wire::form(&[("SynoToken", ticket.token.expose())]);
        url.set_query(Some(&query));
    }
}

fn cookie(ticket: Ticket) -> Result<HeaderValue> {
    secret_header(&format!("id={}", ticket.sid.expose()))
}

fn secret_header(value: &str) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value)
        .map_err(|_| Error::failed("DSM sent an unusable session id"))?;
    value.set_sensitive(true);
    Ok(value)
}
