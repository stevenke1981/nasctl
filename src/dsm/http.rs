//! The HTTPS implementation of [`super::Dsm`]: sessions, version choice and what may be
//! repeated. Owned by the access package.
use super::link::{Link, Ticket};
use super::signin::{self, Device, Failure, Refusal};
use super::state::{KeptSession, StateDir};
use super::{Call, Dsm, SessionInfo, link::notice};
use crate::config::{self, Config};
use crate::credentials::{Found, Provider, SystemCredentials};
use crate::error::{Error, Result};
use crate::secret::Secret;
use serde_json::Value;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Sign-ins that were sent but got no verdict (timeout, DSM restarting) may have counted as
/// failures, so there are at most this many of them within `UNANSWERED_FOR`.
const MOST_UNANSWERED: usize = 3;
const UNANSWERED_FOR: Duration = Duration::from_secs(5 * 60);
/// An upload cannot be repeated, so an older session is checked before one starts.
const FRESH: Duration = Duration::from_secs(30);

pub struct HttpDsm {
    origins: Vec<String>,
    connect_timeout: Duration,
    verify: bool,
    device_name: String,
    trust_device: bool,
    credentials: Box<dyn Provider>,
    state_dir: Option<StateDir>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    link: Option<Arc<Link>>,
    session: Option<Arc<Session>>,
    /// The password that worked, for the next sign-in and `confirm_token`.
    password: Option<Found>,
    refused: Option<Refusal>,
    unanswered: Vec<Instant>,
}

struct Session {
    origin: String,
    account: String,
    sid: Secret,
    token: Secret,
    source: String,
    /// Stored by `nasctl login`: not signed out at the end.
    kept: bool,
    /// When DSM last accepted it.
    accepted: Mutex<Option<Instant>>,
}

impl Session {
    fn ticket(&self) -> Ticket<'_> {
        Ticket {
            sid: &self.sid,
            token: &self.token,
        }
    }
    fn mark(&self) {
        *self.accepted.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    }
    fn forget_mark(&self) {
        *self.accepted.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
    fn is_fresh(&self) -> bool {
        let accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        accepted.is_some_and(|at| at.elapsed() < FRESH)
    }
}

/// DSM answers these before it runs anything.
fn session_is_gone(e: &Error) -> bool {
    let codes = [106, 107, 119];
    matches!(e, Error::Dsm { code, .. } if codes.contains(code))
}

impl HttpDsm {
    /// Does not connect yet.
    pub fn new(config: &Config, no_input: bool) -> Result<Self> {
        let credentials = SystemCredentials::new(&config.auth, no_input);
        Ok(Self::with(config, Box::new(credentials), None))
    }
    /// With other credentials or another folder than `config::state_dir()`.
    pub fn with(
        config: &Config,
        credentials: Box<dyn Provider>,
        state_dir: Option<StateDir>,
    ) -> Self {
        HttpDsm {
            origins: config.nas.origins.clone(),
            connect_timeout: Duration::from_secs(config.nas.connect_timeout_secs.max(1)),
            verify: config.tls.verify,
            device_name: config.session.device_name.clone(),
            trust_device: config.session.trust_device,
            credentials,
            state_dir,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn files(&self) -> Result<StateDir> {
        match &self.state_dir {
            Some(dir) => Ok(dir.clone()),
            None => Ok(StateDir::new(config::state_dir()?)),
        }
    }

    /// Signs in with the password even when there is a session. With `keep` the new session
    /// replaces the stored one. Returns the password too, so that it can be stored.
    pub fn sign_in(&self, keep: bool) -> Result<(SessionInfo, Secret)> {
        let mut state = self.lock();
        let link = self.link(&mut state)?;
        let session = self.password_sign_in(&mut state, &link, None, keep)?;
        let password = state.password.clone();
        let password = password.ok_or_else(|| Error::failed("the password is gone"))?;
        Ok((info(&session), password.value))
    }

    /// Ends the stored session and deletes it. `None`: there was none. The inner error says why
    /// DSM could not be told; the session then ends with DSM's own timeout.
    pub fn end_kept_session(&self) -> Result<Option<Result<()>>> {
        let files = self.files()?;
        let Some(kept) = files.session() else {
            files.remove_session()?;
            return Ok(None);
        };
        files.remove_session()?;
        // Only the address that issued the session gets to see it.
        let origin = [kept.origin.clone()];
        let told = Link::open(&origin, self.connect_timeout, self.verify, &files)
            .and_then(|link| {
                let ticket = Ticket {
                    sid: &kept.sid,
                    token: &kept.token,
                };
                signin::sign_out(&link, ticket)
            })
            .or_else(|e| if session_is_gone(&e) { Ok(()) } else { Err(e) });
        Ok(Some(told))
    }

    fn link(&self, state: &mut State) -> Result<Arc<Link>> {
        if let Some(link) = &state.link {
            return Ok(link.clone());
        }
        let files = self.files()?;
        let link = Link::open(&self.origins, self.connect_timeout, self.verify, &files)?;
        Ok(state.link.insert(Arc::new(link)).clone())
    }

    fn signed_in(&self) -> Result<(Arc<Link>, Arc<Session>)> {
        let mut state = self.lock();
        let link = self.link(&mut state)?;
        let origin = link.origin.to_string();
        if let Some(session) = state.session.clone().filter(|s| s.origin == origin) {
            return Ok((link, session));
        }
        let session = match self.stored_session(&origin)? {
            Some(session) => state.session.insert(Arc::new(session)).clone(),
            None => self.password_sign_in(&mut state, &link, None, false)?,
        };
        Ok((link, session))
    }

    fn stored_session(&self, origin: &str) -> Result<Option<Session>> {
        let wanted = self.credentials.known_account();
        let kept = self.files()?.session().filter(|k| {
            k.origin == origin
                && wanted
                    .as_ref()
                    .is_none_or(|a| a.eq_ignore_ascii_case(&k.account))
        });
        Ok(kept.map(|k| Session {
            origin: k.origin,
            account: k.account,
            sid: k.sid,
            token: k.token,
            source: "cached session".into(),
            kept: true,
            accepted: Mutex::default(),
        }))
    }

    /// Replaces `old`, which DSM no longer accepts, unless another thread already did.
    fn renew(&self, old: &Arc<Session>) -> Result<(Arc<Link>, Arc<Session>)> {
        let mut state = self.lock();
        let link = self.link(&mut state)?;
        if let Some(current) = &state.session
            && !Arc::ptr_eq(current, old)
        {
            return Ok((link, current.clone()));
        }
        state.session = None;
        let session = self.password_sign_in(&mut state, &link, Some(&old.account), old.kept)?;
        Ok((link, session))
    }

    /// The only place that sends the password for a session. A rejected one is never sent again.
    fn password_sign_in(
        &self,
        state: &mut State,
        link: &Arc<Link>,
        account: Option<&str>,
        keep: bool,
    ) -> Result<Arc<Session>> {
        check_not_refused(state)?;
        let files = self.files()?;
        let account = match account {
            Some(a) => a.to_string(),
            None => self.credentials.account()?,
        };
        let found = match state.password.clone() {
            Some(found) => found,
            None => self.credentials.password(&account)?,
        };
        let origin = link.origin.to_string();
        let device_id = files.device(&origin, &account);
        let device = || match &device_id {
            Some(id) => Device::Known {
                name: &self.device_name,
                id,
            },
            None if self.trust_device => Device::Enroll(&self.device_name),
            None => Device::No,
        };
        let mut request = signin::Request {
            account: &account,
            password: &found.value,
            code: None,
            device: device(),
        };
        let code;
        let mut result = signin::sign_in(link, &request);
        if let Err(Failure::CodeNeeded) = result {
            code = self.credentials.otp()?;
            request.code = Some(&code);
            if self.trust_device {
                // A stored device token did not help: ask for a new one.
                request.device = Device::Enroll(&self.device_name);
            }
            result = signin::sign_in(link, &request);
        }
        let answer = match result {
            Ok(answer) => answer,
            Err(Failure::CodeNeeded) => {
                let why = Refusal::Rejected("DSM wants another 2-step code".into());
                return Err(state.refused.insert(why).clone().into());
            }
            Err(Failure::Refused(why)) => {
                state.password = None;
                return Err(state.refused.insert(why).clone().into());
            }
            Err(Failure::NotReady(e)) => {
                state.link = None;
                return Err(e);
            }
            Err(Failure::NoVerdict(e)) => {
                state.unanswered.push(Instant::now());
                if matches!(e, Error::Unreachable(_)) {
                    state.link = None;
                }
                return Err(e);
            }
        };
        state.unanswered.clear();
        state.password = Some(found.clone());
        let session = Arc::new(Session {
            origin,
            account,
            sid: answer.sid,
            token: answer.token,
            source: found.source.into(),
            kept: keep,
            accepted: Mutex::new(Some(Instant::now())),
        });
        let replaced = state.session.replace(session.clone());
        if let Some(old) = replaced.filter(|s| !s.kept && s.origin == session.origin) {
            let _ = signin::sign_out(link, old.ticket());
        }
        // The session works already: a full disk must not turn that into a failure.
        if let Some(id) = answer.device_id.filter(|_| self.trust_device)
            && let Err(e) = files.save_device(&session.origin, &session.account, &id)
        {
            notice(&format!("warning: the trusted device was not stored: {e}"));
        }
        if keep {
            self.keep(&files, link, &session)?;
        }
        Ok(session)
    }

    fn keep(&self, files: &StateDir, link: &Link, session: &Session) -> Result<()> {
        let before = files.session();
        files.save_session(&KeptSession {
            origin: session.origin.clone(),
            account: session.account.clone(),
            sid: session.sid.clone(),
            token: session.token.clone(),
        })?;
        if let Some(old) = before.filter(|b| b.origin == session.origin && b.sid != session.sid) {
            let ticket = Ticket {
                sid: &old.sid,
                token: &old.token,
            };
            let _ = signin::sign_out(link, ticket);
        }
        Ok(())
    }

    /// Runs `send` with the right version and session. It is repeated only after answers that
    /// mean that DSM ran nothing: an unknown method or version, or a session that is gone.
    fn run<T>(
        &self,
        call: &Call,
        mut send: impl FnMut(&Link, &Session, u32) -> Result<T>,
    ) -> Result<T> {
        let (mut link, mut session) = self.signed_in()?;
        let mut versions = link.versions(call)?.into_iter().peekable();
        let mut renewed = false;
        let mut no_method = None;
        while let Some(version) = versions.peek().copied() {
            let e = match send(&link, &session, version) {
                Ok(answer) => {
                    session.mark();
                    link.remember(call, version);
                    return Ok(answer);
                }
                Err(e) => e,
            };
            if session_is_gone(&e) && !renewed {
                renewed = true;
                (link, session) = self.renew(&session)?;
                continue;
            }
            match e {
                Error::Dsm {
                    code: code @ (103 | 104),
                    ..
                } => {
                    session.mark();
                    versions.next();
                    // "No such method" says more than a later "no such version".
                    if code == 103 || versions.peek().is_none() {
                        no_method.get_or_insert(e);
                    }
                }
                Error::Unreachable(_) => {
                    self.drop_link(&link);
                    return Err(e);
                }
                _ => {
                    if matches!(e, Error::Dsm { .. }) && !session_is_gone(&e) {
                        session.mark();
                    }
                    return Err(e);
                }
            }
        }
        Err(no_method.unwrap_or_else(|| Error::failed(format!("{}: no version", call.label()))))
    }

    /// The next call looks for the NAS again: it may be back under another address, or with
    /// other API versions after an update.
    fn drop_link(&self, link: &Arc<Link>) {
        let mut state = self.lock();
        if state.link.as_ref().is_some_and(|l| Arc::ptr_eq(l, link)) {
            state.link = None;
        }
    }

    /// Makes sure that DSM accepts the session, with a call that every account may send.
    fn check_session(&self) -> Result<(Arc<Link>, Arc<Session>)> {
        let (link, session) = self.signed_in()?;
        if session.is_fresh() {
            return Ok((link, session));
        }
        match self.call(&Call::read("SYNO.Core.System", "info").version(1)) {
            Err(e @ Error::Dsm { .. }) if session_is_gone(&e) => Err(e),
            // Any other answer, "insufficient privilege" included, comes from a valid session.
            Ok(_) | Err(Error::Dsm { .. }) => self.signed_in(),
            Err(e) => Err(e),
        }
    }
}

fn check_not_refused(state: &mut State) -> Result<()> {
    if let Some(why) = &state.refused {
        return Err(why.clone().into());
    }
    state.unanswered.retain(|at| at.elapsed() < UNANSWERED_FOR);
    if state.unanswered.len() >= MOST_UNANSWERED {
        return Err(Error::Unreachable(
            "DSM did not answer several sign-ins; pausing for five minutes, because each may \
             count as a failure"
                .into(),
        ));
    }
    Ok(())
}

fn info(session: &Session) -> SessionInfo {
    SessionInfo {
        origin: session.origin.clone(),
        account: session.account.clone(),
        credential_source: session.source.clone(),
    }
}

impl Dsm for HttpDsm {
    fn call(&self, call: &Call) -> Result<Value> {
        self.run(call, |link, session, version| {
            link.post(call, version, Some(session.ticket()), &[])
        })
    }

    /// The body can be read only once, so nothing is repeated: without `call.version` the
    /// highest version is used, and the session is checked beforehand.
    fn upload(
        &self,
        call: &Call,
        name: &str,
        size: u64,
        body: Box<dyn Read + Send>,
    ) -> Result<Value> {
        let (link, session) = self.check_session()?;
        let versions = link.versions(call)?;
        let version = versions.first().copied().unwrap_or(1);
        let result = link.upload(call, version, session.ticket(), name, size, body);
        match &result {
            Ok(_) => session.mark(),
            Err(Error::Unreachable(_)) => self.drop_link(&link),
            // The next upload checks the session again instead of trusting its age.
            Err(e) if session_is_gone(e) => session.forget_mark(),
            Err(_) => {}
        }
        result
    }

    fn download(&self, call: &Call, to: &mut dyn Write) -> Result<u64> {
        self.run(call, |link, session, version| {
            link.download(call, version, session.ticket(), to)
        })
    }

    fn confirm_token(&self) -> Result<Secret> {
        const API: &str = "SYNO.Core.User.PasswordConfirm";
        // First of all a session: signing in may already have asked for the password.
        let (link, session) = self.check_session()?;
        if link.api(API).is_none() {
            return Err(super::wire::dsm_error(API, "auth", 102, Value::Null));
        }
        let password = {
            let mut state = self.lock();
            check_not_refused(&mut state)?;
            state.password.clone()
        };
        let password = match password {
            Some(found) => found,
            None => self.credentials.password(&session.account)?,
        };
        let call = Call::write(API, "auth").version(2);
        let result = self.run(&call, |link, session, version| {
            let secrets = [("password", &password.value)];
            link.post(&call, version, Some(session.ticket()), &secrets)
        });
        match result {
            Ok(data) => {
                let token = crate::model::text(&data, "SynoConfirmPWToken");
                if token.is_empty() {
                    return Err(Error::failed("DSM confirmed the password without a token"));
                }
                self.lock().password = Some(password);
                Ok(Secret::new(token))
            }
            // Which code means a wrong password is not documented, so every code that is not
            // about the call or the session counts as one.
            Err(Error::Dsm { code, .. }) if !matches!(code, 102..=107 | 114 | 119 | 120) => {
                let mut state = self.lock();
                state.password = None;
                let why = format!("the password was not confirmed (error {code})");
                Err(state.refused.insert(Refusal::Rejected(why)).clone().into())
            }
            Err(e) => Err(e),
        }
    }

    fn session(&self) -> Result<SessionInfo> {
        Ok(info(&self.check_session()?.1))
    }
}

impl Drop for HttpDsm {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let (Some(link), Some(session)) = (&state.link, &state.session)
            && !session.kept
            && session.origin == link.origin.to_string()
        {
            let _ = signin::sign_out(link, session.ticket());
        }
    }
}
