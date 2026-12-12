use super::Surroundings;
use crate::context::Ctx;
use crate::credentials::Provider;
use crate::dsm::{Call, Dsm, SessionInfo, origin::Origin};
use crate::error::{Error, Result};
use crate::model::advisories::{self, State};
use crate::model::{list, number, text, version::DsmVersion};
use crate::outcome::{Outcome, table};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, clap::Args)]
pub struct Args {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Pass,
    Warn,
    Fail,
    Skip,
}
use Level::{Fail, Pass, Skip, Warn};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Check {
    check: &'static str,
    result: Level,
    detail: String,
    /// What to do about it; empty when nothing is to be done.
    next_step: String,
}

fn check(
    check: &'static str,
    result: Level,
    detail: impl Into<String>,
    next_step: impl Into<String>,
) -> Check {
    Check {
        check,
        result,
        detail: detail.into(),
        next_step: next_step.into(),
    }
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    Ok(report(ctx, credentials(ctx, &Surroundings::system()?)))
}

/// Reads only. `ctx.dsm` tries a password once; after that nothing here signs in again.
fn report(ctx: &Ctx, credentials: Check) -> Outcome {
    let mut checks = vec![configuration(ctx), credentials, staging(ctx)];
    if checks[0].result == Fail {
        skip(
            &mut checks,
            &["address", "certificate", "sign-in"],
            "no usable configuration",
        );
        skip(&mut checks, &SIGNED_IN, "not signed in");
    } else {
        match connection(ctx, &mut checks) {
            Some(info) => signed_in(ctx, &info, &mut checks),
            None => skip(&mut checks, &SIGNED_IN, "not signed in"),
        }
    }
    let mut rows = vec![["CHECK", "RESULT", "DETAIL"].map(String::from).to_vec()];
    for c in &checks {
        let level = match c.result {
            Pass => "pass",
            Warn => "WARN",
            Fail => "FAIL",
            Skip => "skip",
        };
        rows.push(vec![c.check.into(), level.into(), c.detail.clone()]);
    }
    let mut shown = table(&rows);
    let steps: Vec<_> = checks.iter().filter(|c| !c.next_step.is_empty()).collect();
    if !steps.is_empty() {
        shown += "\nNext steps:\n";
        for c in &steps {
            shown += &crate::outcome::safe(&format!("- {}: {}", c.check, c.next_step));
            shown.push('\n');
        }
    }
    let attention = checks.iter().any(|c| matches!(c.result, Fail | Warn));
    Outcome::new(json!({ "ok": !attention, "checks": checks }), shown).with_exit(attention.into())
}

fn skip(checks: &mut Vec<Check>, names: &[&'static str], why: &str) {
    checks.extend(names.iter().map(|name| check(name, Skip, why, "")));
}

fn configuration(ctx: &Ctx) -> Check {
    const NAME: &str = "configuration";
    let origins = &ctx.config.nas.origins;
    let file = ctx.config.file.display();
    if origins.is_empty() {
        let step = "run `nasctl setup`";
        return check(NAME, Fail, format!("{file}: no NAS address"), step);
    }
    if let Some(e) = origins.iter().find_map(|o| Origin::parse(o).err()) {
        return check(NAME, Fail, e.to_string(), "correct nas.origins");
    }
    if let Err(e) = ctx.config.nas.expects([127, 0, 0, 1].into()) {
        return check(NAME, Fail, e.to_string(), "correct nas.allowed_networks");
    }
    check(NAME, Pass, file.to_string(), "")
}

/// Everything that runs as root needs this folder, and an attack is a bad moment to find out.
fn staging(ctx: &Ctx) -> Check {
    const NAME: &str = "staging folder";
    let folder = ctx.config.deploy.stage_dir.trim();
    if folder.is_empty() {
        let detail = "deploy.stage_dir is not set: `incident contain`, `incident --deep`, \
                      `incident fix` for the account admin and `root-exec` do not work";
        let step = "run `nasctl setup --stage-dir /docker/.nasctl`, with a File Station folder \
                    that only you can write to";
        return check(NAME, Warn, detail, step);
    }
    match crate::files::clean_path(folder) {
        Ok(folder) => check(NAME, Pass, folder, ""),
        Err(e) => check(NAME, Fail, e.to_string(), "correct deploy.stage_dir"),
    }
}

/// Says what is set up without running a command or asking.
fn credentials(ctx: &Ctx, around: &Surroundings) -> Check {
    const NAME: &str = "credentials";
    let provider = around.credentials(&ctx.config.auth, true);
    let account = provider.known_account();
    let kept = around.state.session().is_some();
    let step = "set auth.password_command, or run `nasctl login --save`";
    match provider.has_password(account.as_deref()) {
        Ok(true) => check(NAME, Pass, "a password source is set up", ""),
        Ok(false) if kept => check(NAME, Pass, "a kept session, no password source", ""),
        Ok(false) if !ctx.no_input => check(NAME, Pass, "the password is asked for", ""),
        Ok(false) => check(NAME, Fail, "no password source and nobody to ask", step),
        Err(e) => check(NAME, Fail, e.to_string(), step),
    }
}

/// Address, certificate and sign-in, all told from one attempt to get a session.
fn connection(ctx: &Ctx, checks: &mut Vec<Check>) -> Option<SessionInfo> {
    let mut push = |name, level, detail: String, step: &str| {
        checks.push(check(name, level, detail, step));
    };
    let pinned = if ctx.config.tls.verify {
        "checked by the system"
    } else {
        "matches the stored one"
    };
    let e = match ctx.dsm.session() {
        Ok(info) => {
            push("address", Pass, info.origin.clone(), "");
            if info.origin.starts_with("http://") {
                let detail = "not encrypted: the password is readable on the network";
                let step = "use the https:// address, usually with port 5001";
                push("certificate", Warn, detail.into(), step);
            } else {
                push("certificate", Pass, pinned.into(), "");
            }
            let detail = format!("{} (from: {})", info.account, info.credential_source);
            push("sign-in", Pass, detail, "");
            return Some(info);
        }
        Err(e) => e,
    };
    let why = e.to_string();
    match &e {
        Error::CertificateChanged { .. } => {
            push("address", Pass, "the NAS answers".into(), "");
            let step = "compare the fingerprint with the one in DSM; if you replaced the \
                        certificate yourself, run `nasctl trust --reset ORIGIN`";
            push("certificate", Fail, why, step);
            push("sign-in", Skip, "nothing was sent".into(), "");
        }
        Error::SignIn(_) | Error::AutoBlocked | Error::NeedInput { .. } => {
            push("address", Pass, "the NAS answers".into(), "");
            push("certificate", Pass, "accepted".into(), "");
            let step = match &e {
                Error::AutoBlocked => "Control Panel > Security > Protection, from another address",
                Error::NeedInput { .. } => "",
                _ => "correct the account or password before the next try",
            };
            push("sign-in", Fail, why, step);
        }
        _ => {
            let step = "check nas.origins, the network and that the NAS is on";
            push("address", Fail, why, step);
            push("certificate", Skip, "no connection".into(), "");
            push("sign-in", Skip, "no connection".into(), "");
        }
    }
    None
}

/// The checks that need a session.
const SIGNED_IN: [&str; 4] = [
    "administrator",
    "dsm version",
    "2-step verification",
    "clock",
];

fn signed_in(ctx: &Ctx, info: &SessionInfo, checks: &mut Vec<Check>) {
    let dsm = &*ctx.dsm;
    for (i, name) in SIGNED_IN.into_iter().enumerate() {
        let result = match i {
            0 => administrator(dsm, &info.account),
            1 => dsm_version(dsm, &ctx.config.nas.latest_dsm),
            2 => two_step(dsm, &info.account),
            _ => clock(dsm),
        };
        match result {
            Ok((level, detail, step)) => checks.push(check(name, level, detail, step)),
            Err(e) => {
                checks.push(check(name, Warn, format!("cannot be read: {e}"), ""));
                // The session is gone and DSM refuses a new one, or does not answer any more.
                let lost = e.exit_code() >= 3;
                if lost {
                    skip(checks, &SIGNED_IN[i + 1..], "the connection was lost");
                    return;
                }
            }
        }
    }
}

type Finding = Result<(Level, String, String)>;

fn finding(level: Level, detail: impl Into<String>, step: impl Into<String>) -> Finding {
    Ok((level, detail.into(), step.into()))
}

fn administrator(dsm: &dyn Dsm, account: &str) -> Finding {
    const STEP: &str = "use an account of the group administrators";
    match dsm.call(&Call::read("SYNO.Core.System", "info").version(1)) {
        Err(Error::Dsm { code: 105, .. }) => {
            return finding(Fail, "the account is not an administrator", STEP);
        }
        other => other?,
    };
    let members = dsm.call(
        &Call::read("SYNO.Core.Group.Member", "list")
            .arg("group", "administrators")
            .arg("ingroup", true),
    )?;
    if list(&members, "users").iter().any(|u| is(u, account)) {
        finding(Pass, "member of the group administrators", "")
    } else {
        finding(Warn, "not listed in the group administrators", STEP)
    }
}

fn is(user: &Value, account: &str) -> bool {
    !account.is_empty() && text(user, "name").eq_ignore_ascii_case(account)
}

fn dsm_version(dsm: &dyn Dsm, expected: &str) -> Finding {
    let version = DsmVersion::load(dsm)?;
    judge_version(&version, expected, &advisories::dsm(&version))
}

fn judge_version(
    version: &DsmVersion,
    expected: &str,
    verdicts: &[advisories::Verdict],
) -> Finding {
    const STEP: &str = "update DSM: `nasctl upgrade`";
    // An advisory that does not name this branch matters only when no other one does.
    let known = advisories::knows_version(verdicts);
    let verdicts: Vec<_> = verdicts
        .iter()
        .filter(|v| !known || v.state != State::Unknown)
        .cloned()
        .collect();
    let worst = advisories::overall(&verdicts);
    let names: Vec<&str> = verdicts
        .iter()
        .filter(|v| v.state == worst)
        .map(|v| v.advisory)
        .collect();
    let names = names.join(", ");
    match worst {
        State::Vulnerable => {
            return finding(Fail, format!("{version} is vulnerable ({names})"), STEP);
        }
        State::NoFix => {
            let step = "upgrade to a DSM version that still gets fixes";
            return finding(Fail, format!("{version} gets no fix ({names})"), step);
        }
        State::Unknown => {
            let detail = format!("{version}: not known whether the security advisories apply");
            return finding(
                Warn,
                detail,
                "check for a newer nasctl or read the advisories",
            );
        }
        State::Patched | State::NotAffected => {}
    }
    match DsmVersion::parse(expected) {
        Some(newest) if *version < newest => {
            finding(Warn, format!("{version}, but {newest} is expected"), STEP)
        }
        None if !expected.is_empty() => finding(
            Warn,
            format!("{version}; nas.latest_dsm is not a DSM version"),
            "correct nas.latest_dsm",
        ),
        _ => finding(Pass, format!("{version}, no open advisory"), ""),
    }
}

fn two_step(dsm: &dyn Dsm, account: &str) -> Finding {
    let users = dsm.call(
        &Call::read("SYNO.Core.User", "list")
            .arg("type", "local")
            .arg("offset", 0)
            .arg("limit", -1)
            .arg("additional", json!(["expired", "2fa_status"])),
    )?;
    let Some(user) = list(&users, "users").iter().find(|u| is(u, account)) else {
        return finding(Warn, "the account is not among the local users", "");
    };
    // Some DSM versions put the additional fields into an object of their own.
    let status = [&user["2fa_status"], &user["additional"]["2fa_status"]];
    match status.iter().find_map(|s| s.as_bool()) {
        Some(true) => finding(Pass, "on", ""),
        Some(false) => finding(
            Warn,
            "off for this account",
            "turn it on in DSM > Personal > Security, then `nasctl login --trust-device`",
        ),
        None => finding(Warn, "DSM does not say whether it is on", ""),
    }
}

fn clock(dsm: &dyn Dsm) -> Finding {
    let before = jiff::Timestamp::now().as_second();
    let data = dsm.call(&Call::read("SYNO.Core.Region.NTP", "get").version(3))?;
    let after = jiff::Timestamp::now().as_second();
    let nas = number(&data, "timestamp").and_then(|t| i64::try_from(t).ok());
    let Some(nas) = nas else {
        return finding(Warn, "DSM does not say what time it is", "");
    };
    // The NAS read its clock at some moment between the two.
    let off = if nas < before {
        nas.saturating_sub(before)
    } else {
        nas.saturating_sub(after).max(0)
    };
    if off.abs() > 60 {
        let detail = format!("the NAS is {off:+} s off from this computer");
        finding(Warn, detail, "check both time servers: `nasctl time`")
    } else {
        finding(Pass, "agrees with this computer", "")
    }
}

#[cfg(test)]
mod tests;
