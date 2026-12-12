//! Applies a plan step by step and reads every setting back.
use super::plan::{Action, Change, Check, FirewallChange, Plan, Step, apply_profile, set_profile};
use super::snapshots::{BY_DAYS, RETENTION, SNAPSHOT, set_retention};
use crate::commands::security::address::{Connect, host_port, parse_source};
use crate::commands::security::firewall::{self, APPLY, FIREWALL};
use crate::commands::security::{audit::no_session, state};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::snapshots::flag;
use crate::model::{number, text};
use crate::root::RootJob;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

/// Background jobs of DSM are asked for this often, every two seconds.
const POLLS: u32 = 60;

fn pause() {
    if !cfg!(test) {
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Done {
    pub change: Change,
    pub target: String,
    pub ok: bool,
    pub message: String,
}

pub fn run(ctx: &Ctx, plan: &Plan, connect: Connect) -> Vec<Done> {
    let mut out: Vec<Done> = Vec::new();
    let mut lost: Option<String> = None;
    for step in &plan.steps {
        let result = match &lost {
            Some(e) => Err(Error::failed(format!("not attempted: {e}"))),
            None => one(ctx, step, connect),
        };
        if let Err(e) = &result
            && no_session(&*ctx.dsm, e)
        {
            lost = Some(e.to_string());
        }
        out.push(Done {
            change: step.change,
            target: step.target.clone(),
            ok: result.is_ok(),
            message: match result {
                Ok(()) => format!("{} -> {}", step.current, step.new),
                Err(e) => e.to_string(),
            },
        });
    }
    out
}

fn one(ctx: &Ctx, step: &Step, connect: Connect) -> Result<()> {
    let dsm = &*ctx.dsm;
    match &step.action {
        Action::Calls(calls, check) => {
            for c in calls {
                let answer = dsm.call(c)?;
                if *check == Check::RouterOff {
                    let status = Call::read(state::ROUTER, "save_status").version(1);
                    wait(dsm, &status, &answer)?;
                }
            }
            match (verify(dsm, check), check) {
                (Err(e), Check::Retention { share, before, .. }) if !no_session(dsm, &e) => {
                    Err(retention_undone(dsm, share, before, e))
                }
                (result, _) => result,
            }
        }
        Action::Root(script, check) => {
            let job = RootJob {
                label: "fix".into(),
                script: script.clone(),
                timeout_secs: 60,
            };
            let out = ctx.root.run(dsm, &ctx.config, &job)?;
            verify(dsm, check)
                .map_err(|e| Error::failed(format!("{e} (script status {})", out.exit)))
        }
        Action::Firewall(f) => firewall(dsm, f, connect),
    }
}

fn get_retention(dsm: &dyn Dsm, share: &str) -> Result<Value> {
    dsm.call(&Call::read(RETENTION, "get").version(1).arg("name", share))
}

/// A retention that is not the intended one may delete any number of snapshots.
fn retention_undone(dsm: &dyn Dsm, share: &str, before: &Value, why: Error) -> Error {
    let policy = |v: &Value| number(v, "policyType");
    let back = dsm
        .call(&set_retention(share, before))
        .and_then(|_| get_retention(dsm, share))
        .and_then(|v| {
            if policy(&v) == policy(before) {
                Ok(())
            } else {
                Err(Error::failed("it reads back differently too"))
            }
        });
    Error::failed(match back {
        Ok(()) => format!("{why}. The previous one is set again"),
        Err(e) => format!(
            "{why}. The previous one could not be set again ({e}): correct it in Snapshot \
             Replication now, because DSM may delete snapshots"
        ),
    })
}

/// Waits for the job whose `task_id` is in `started`.
fn wait(dsm: &dyn Dsm, status: &Call, started: &Value) -> Result<()> {
    let task = text(started, "task_id");
    if task.is_empty() {
        return Err(Error::failed(format!(
            "DSM returned no task for {}",
            status.label()
        )));
    }
    for _ in 0..POLLS {
        let v = dsm.call(&status.clone().arg("task_id", task.as_str()))?;
        if flag(&v["finish"]) == Some(true) {
            return match flag(&v["success"]) {
                Some(false) => Err(Error::failed(format!("{} reports a failure", status.api))),
                _ => Ok(()),
            };
        }
        pause();
    }
    Err(Error::failed(format!("{} did not finish", status.api)))
}

fn verify(dsm: &dyn Dsm, check: &Check) -> Result<()> {
    let expect = |ok: bool, what: &str| {
        if ok {
            Ok(())
        } else {
            Err(Error::failed(format!(
                "DSM accepted the change, but {what}"
            )))
        }
    };
    match check {
        Check::LockOff { share } => {
            let v = dsm.call(
                &Call::read(RETENTION, "get_worm_lock")
                    .version(1)
                    .arg("name", share.as_str())
                    .arg("type", "Share"),
            )?;
            expect(
                flag(&v["worm_lock_enable"]) == Some(false),
                "the lock is still on",
            )
        }
        Check::Scheduled { share } => {
            let v = dsm.call(
                &Call::read(SNAPSHOT, "get_schedule")
                    .version(1)
                    .arg("name", share.as_str()),
            )?;
            let on =
                flag(&v["enable_snapshot_schedule"]) == Some(true) && text(&v, "task_id") != "-1";
            expect(on, "there is still no schedule")
        }
        Check::Retention { share, days, .. } => {
            let v = get_retention(dsm, share)?;
            let ok = number(&v, "policyType") == Some(BY_DAYS)
                && number(&v, "retainDay") == Some(u64::from(*days));
            expect(ok, "the retention is not the one that was set")
        }
        Check::PackageStopped { id } => state::wait_package(dsm, id, false),
        Check::Smb2 => expect(state::smb(dsm)?.min >= 1, "SMB1 is still allowed"),
        Check::QuickconnectOff => expect(!state::quickconnect(dsm)?, "QuickConnect is still on"),
        Check::UpnpOff => expect(!state::upnp(dsm)?, "the port forwarding is still on"),
        Check::RouterOff => {
            let left = state::router_rules(dsm)?;
            expect(
                !left.iter().any(state::router_rule_on),
                "some router rules are still enabled",
            )
        }
        Check::Autoblock { attempts, allow } => {
            let (on, v) = state::autoblock(dsm)?;
            expect(on, "auto block is still off")?;
            expect(
                number(&v, "attempts") == Some(u64::from(*attempts)),
                "the number of attempts is different",
            )?;
            allow_listed(dsm, allow)
        }
        Check::AdminOff => {
            let off = state::users(dsm)?
                .iter()
                .any(|u| u.name == "admin" && u.expired == "now");
            expect(off, "the account admin is not reported as disabled")
        }
    }
}

fn allow_listed(dsm: &dyn Dsm, allow: &[String]) -> Result<()> {
    let call = Call::read(format!("{}.Rules", state::AUTOBLOCK), "list")
        .version(1)
        .arg("type", "allow")
        .arg("offset", 0)
        .arg("limit", -1);
    let list = dsm.call(&call).map_err(|e| {
        Error::failed(format!(
            "auto block is on, but its allow list is unknown: {e}"
        ))
    })?;
    let missing: Vec<&str> = allow
        .iter()
        .map(String::as_str)
        .filter(|a| !contains_network(&list, a))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(Error::failed(format!(
        "auto block is on, but DSM's allow list does not show {}; add them in Control Panel > \
         Security > Protection",
        missing.join(", ")
    )))
}

/// DSM may store a network in another notation than it was given.
fn contains_network(v: &Value, wanted: &str) -> bool {
    match v {
        Value::String(s) => {
            s == wanted || parse_source(s).is_some_and(|n| Some(n) == parse_source(wanted))
        }
        Value::Array(a) => a.iter().any(|v| contains_network(v, wanted)),
        Value::Object(o) => o.values().any(|v| contains_network(v, wanted)),
        _ => false,
    }
}

const WAY_BACK: &str = "Ways back in: use a computer in one of the allowed networks; or hold the \
                        RESET button of the NAS for 4 seconds until it beeps, which disables the \
                        firewall rules, but also resets the network settings and the account admin";

/// Stores the profile, reads it back, and only then lets DSM use it. When this computer cannot
/// open a new connection afterwards, the old state is restored over the connection that still
/// exists: a firewall does not cut established ones.
fn firewall(dsm: &dyn Dsm, f: &FirewallChange, connect: Connect) -> Result<()> {
    let (host, port) = host_port(&dsm.session()?.origin)
        .ok_or_else(|| Error::failed("the address of the NAS is not known"))?;
    let name = &f.before.name;
    let stored = dsm
        .call(&set_profile(Value::Object(f.after.profile.clone())))
        .and_then(|_| firewall::load_profile(dsm, name))
        .and_then(|p| {
            f.after
                .check(&p, &f.before.profile, &f.own, &f.networks)
                .map_err(|e| Error::failed(format!("DSM stored the rules differently: {e}")))
        });
    if let Err(e) = stored {
        return Err(not_applied(dsm, f, e));
    }
    if let Err(e) = start_profile(dsm, name) {
        return Err(undone(dsm, f, e, (&host, port), connect));
    }
    if !reachable(dsm, (&host, port), connect) {
        let e = Error::failed("after the change this computer cannot connect any more");
        return Err(undone(dsm, f, e, (&host, port), connect));
    }
    let (on, active) = firewall::enabled(dsm)?;
    if !on || active != *name {
        return Err(Error::failed(
            "DSM accepted the rules, but the firewall is not on; turn it on in Control Panel > \
             Security > Firewall",
        ));
    }
    Ok(())
}

fn start_profile(dsm: &dyn Dsm, name: &str) -> Result<()> {
    let started = dsm.call(&apply_profile(name))?;
    let result = wait(dsm, &Call::read(APPLY, "status").version(1), &started);
    let stop = Call::write(APPLY, "stop")
        .version(1)
        .arg("task_id", text(&started, "task_id"));
    // Only ends the job; `status` has already said how it went.
    let _ = dsm.call(&stop);
    result
}

/// A new connection, because an established one survives every firewall rule. The undo needs that
/// old one, and both DSM and this program close a connection that is not used for a while:
/// therefore something is sent over it before the first and after each attempt.
fn reachable(dsm: &dyn Dsm, (host, port): (&str, u16), connect: Connect) -> bool {
    let _ = firewall::enabled(dsm);
    for attempt in 0..3 {
        if attempt > 0 {
            pause();
        }
        let open = connect(host, port);
        let alive = firewall::enabled(dsm).is_ok();
        if open && alive {
            return true;
        }
    }
    false
}

/// Puts the stored rules back; DSM never used the new ones.
fn not_applied(dsm: &dyn Dsm, f: &FirewallChange, why: Error) -> Error {
    match dsm.call(&set_profile(old_profile(f))) {
        Ok(_) => Error::failed(format!("{why}. The firewall was not changed")),
        Err(e) => Error::failed(format!(
            "{why}. The new rules are stored but not in use, and the old ones could not be put \
             back ({e}): check Control Panel > Security > Firewall"
        )),
    }
}

fn old_profile(f: &FirewallChange) -> Value {
    let mut old = f.before.profile.clone();
    old.entry("name")
        .or_insert_with(|| Value::String(f.before.name.clone()));
    Value::Object(old)
}

fn undone(
    dsm: &dyn Dsm,
    f: &FirewallChange,
    why: Error,
    target: (&str, u16),
    connect: Connect,
) -> Error {
    let name = &f.before.name;
    let store = || dsm.call(&set_profile(old_profile(f))).map(|_| ());
    let mut problems = Vec::new();
    let mut note = |what: &str, result: Result<()>| {
        if let Err(e) = result {
            problems.push(format!("{what}: {e}"));
        }
    };
    if f.before.enabled {
        let restored = store().and_then(|_| start_profile(dsm, name));
        note("the previous rules are not back", restored);
    } else {
        // Off first: that alone lets this computer in again. The stored rules matter only when
        // somebody switches the firewall on later, so neither may depend on the other.
        let off = Call::write(FIREWALL, "set")
            .version(1)
            .arg("enable_firewall", false)
            .arg("profile_name", name.as_str());
        note(
            "switching the firewall off failed",
            dsm.call(&off).map(|_| ()),
        );
        note("the previous rules are not stored again", store());
    }
    let inside = reachable(dsm, target, connect);
    if let Ok((on, _)) = firewall::enabled(dsm)
        && on != f.before.enabled
    {
        note(
            "read back",
            Err(Error::failed(if on {
                "the firewall is still on"
            } else {
                "the firewall is off"
            })),
        );
    }
    let problems = problems.join("; ");
    Error::failed(match (inside, problems.is_empty()) {
        (true, true) => format!("{why}. The previous firewall settings are active again"),
        (true, false) => format!(
            "{why}. This computer can connect again, but not everything is as before \
             ({problems}): check Control Panel > Security > Firewall"
        ),
        (false, true) => format!(
            "{why}. The previous settings were sent, but the NAS still does not answer. {WAY_BACK}"
        ),
        (false, false) => format!(
            "{why}. Going back to the previous settings failed too ({problems}). {WAY_BACK}"
        ),
    })
}
