//! `SYNO.API.Auth`: one sign-in request and what its answer means.
use super::link::{Link, Ticket};
use super::{Call, wire};
use crate::error::{Error, Result};
use crate::model::text;
use crate::secret::Secret;

const AUTH: &str = "SYNO.API.Auth";
/// The name sign-in and sign-out share.
const SESSION: &str = "nasctl";
/// The newest version whose answer is known to have `sid` and `synotoken`.
const VERSION: u32 = 6;

/// What stops every further sign-in of this process: DSM blocks the address after a few
/// failures, so the same answer is not asked for twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Rejected(String),
    AutoBlocked,
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Rejected(why) => Error::SignIn(why),
            Refusal::AutoBlocked => Error::AutoBlocked,
        }
    }
}

pub enum Failure {
    /// The password was right, a 2-step code is missing.
    CodeNeeded,
    Refused(Refusal),
    /// DSM is updating and says so; the password was not looked at.
    NotReady(Error),
    /// It is not known whether DSM looked at the password: timeout or an unusable answer.
    NoVerdict(Error),
}

pub struct Request<'a> {
    pub account: &'a str,
    pub password: &'a Secret,
    pub code: Option<&'a Secret>,
    pub device: Device<'a>,
}

/// How a trusted device takes part in a sign-in.
pub enum Device<'a> {
    No,
    /// Ask DSM to trust this computer under that name.
    Enroll(&'a str),
    Known {
        name: &'a str,
        id: &'a Secret,
    },
}

pub struct Answer {
    pub sid: Secret,
    pub token: Secret,
    pub device_id: Option<Secret>,
}

/// Sends the password exactly once.
pub fn sign_in(link: &Link, r: &Request) -> Result<Answer, Failure> {
    let version = match link.api(AUTH) {
        Some(info) => VERSION.clamp(info.min, info.max),
        None => {
            let e = wire::dsm_error(AUTH, "login", 102, Default::default());
            return Err(Failure::NotReady(e));
        }
    };
    let mut call = Call::read(AUTH, "login")
        .arg("account", r.account)
        .arg("session", SESSION)
        .arg("format", "sid")
        .arg("enable_syno_token", "yes");
    let mut secrets = vec![("passwd", r.password)];
    secrets.extend(r.code.map(|code| ("otp_code", code)));
    match &r.device {
        Device::No => {}
        Device::Enroll(name) => {
            call = call
                .arg("enable_device_token", "yes")
                .arg("device_name", *name);
        }
        Device::Known { name, id } => {
            call = call.arg("device_name", *name);
            secrets.push(("device_id", id));
        }
    }
    let data = match link.post(&call, version, None, &secrets) {
        Ok(data) => data,
        Err(Error::Dsm { code, .. }) => return Err(judge(code, r.code.is_some())),
        Err(e) => return Err(Failure::NoVerdict(e)),
    };
    let secret = |key: &str| Some(text(&data, key)).filter(|s| !s.is_empty());
    let sid = secret("sid").ok_or_else(|| {
        Failure::NoVerdict(Error::failed("DSM accepted the sign-in without a session"))
    })?;
    Ok(Answer {
        sid: Secret::new(sid),
        token: Secret::new(secret("synotoken").unwrap_or_default()),
        // `did` up to version 6, `device_id` from version 7 on.
        device_id: secret("did")
            .or_else(|| secret("device_id"))
            .map(Secret::new),
    })
}

fn judge(code: i64, with_code: bool) -> Failure {
    let rejected = |why: &str| Failure::Refused(Refusal::Rejected(why.to_string()));
    match code {
        400 => rejected("wrong account or password"),
        401 => rejected("the account is disabled"),
        402 => rejected("the account may not sign in"),
        403 if !with_code => Failure::CodeNeeded,
        403 | 404 => rejected("the 2-step code was not accepted"),
        406 => rejected(
            "2-step verification is enforced but not set up for this account; sign in to DSM in \
             a browser once",
        ),
        407 => Failure::Refused(Refusal::AutoBlocked),
        408..=410 => rejected("the password has expired; change it in DSM first"),
        498 | 499 => Failure::NotReady(Error::Unreachable(
            if code == 498 {
                "DSM is installing an update and accepts no sign-in"
            } else {
                "DSM is not ready yet after an update"
            }
            .into(),
        )),
        _ => rejected(&format!("error {code}")),
    }
}

/// Best effort; the session would otherwise live until DSM's timeout.
pub fn sign_out(link: &Link, ticket: Ticket) -> Result<()> {
    let version = link
        .api(AUTH)
        .map_or(VERSION, |info| VERSION.clamp(info.min, info.max));
    let call = Call::read(AUTH, "logout")
        .arg("session", SESSION)
        .timeout(5);
    link.post(&call, version, Some(ticket), &[]).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_its_exit_status() {
        let exit = |code, with_code| match judge(code, with_code) {
            Failure::CodeNeeded => 0,
            Failure::Refused(r) => Error::from(r).exit_code(),
            Failure::NotReady(e) | Failure::NoVerdict(e) => e.exit_code(),
        };
        for code in [400, 401, 402, 404, 406, 408, 409, 410, 105, 999] {
            assert_eq!(exit(code, false), 4, "{code}");
        }
        assert_eq!(exit(403, false), 0);
        assert_eq!(exit(403, true), 4, "a code is asked for once");
        assert_eq!(exit(407, false), 5);
        assert_eq!((exit(498, false), exit(499, false)), (6, 6));
    }
}
