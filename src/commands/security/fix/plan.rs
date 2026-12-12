//! What `incident fix` would change, decided from reads alone.
use super::Args;
use super::snapshots;
use crate::commands::security::address::{expected_ipv4, host_port, is_public};
use crate::commands::security::firewall::{self, APPLY, Firewall, Hardened, PROFILE};
use crate::commands::security::ransom_scan::Scan;
use crate::commands::security::signins::{self, Log};
use crate::commands::security::state::{
    self, AUTOBLOCK, PACKAGE_CONTROL, QUICKCONNECT, ROUTER, SMB, UPNP,
};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use crate::model::advisories::{self, State};
use crate::model::version::DsmVersion;
use ipnet::Ipv4Net;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

/// In the order they are applied: what protects data first, what can cut the connection last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    /// Turn off the immutable lock where the model does not support it
    SnapshotLock,
    /// Create daily snapshot schedules and, where none is set, a retention
    Snapshots,
    /// Stop running packages with known vulnerabilities
    Packages,
    /// Set the minimum SMB protocol to SMB2
    Smb1,
    /// Turn off QuickConnect and its port forwarding
    Quickconnect,
    /// Disable the port rules DSM created on the router
    Router,
    /// Turn on auto block and allow-list the expected networks
    Autoblock,
    /// Disable the built-in account admin
    Admin,
    /// Let only this computer and the expected networks in
    Firewall,
}

/// How a step is verified: by reading the setting back.
#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    LockOff { share: String },
    Scheduled { share: String },
    Retention { share: String, days: u32 },
    PackageStopped { id: String },
    Smb2,
    QuickconnectOff,
    UpnpOff,
    RouterOff,
    Autoblock { attempts: u32, allow: Vec<String> },
    AdminOff,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Calls(Vec<Call>, Check),
    /// A script that runs once as root.
    Root(String, Check),
    Firewall(Box<FirewallChange>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct FirewallChange {
    pub before: Firewall,
    pub after: Hardened,
    pub own: Vec<Ipv4Addr>,
    pub networks: Vec<Ipv4Net>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub change: Change,
    /// The share, package or service; may come from the NAS.
    pub target: String,
    pub current: String,
    pub new: String,
    pub notes: Vec<String>,
    pub action: Action,
}

impl Step {
    pub fn to_json(&self) -> Value {
        let call = |c: &Call| {
            json!({
                "api": c.api, "method": c.method, "version": c.version, "params": c.params,
            })
        };
        let (calls, script) = match &self.action {
            Action::Calls(calls, _) => (calls.iter().map(call).collect(), None),
            Action::Root(script, _) => (vec![], Some(script)),
            Action::Firewall(f) => (f.calls().iter().map(call).collect(), None),
        };
        json!({
            "change": self.change, "target": self.target, "current": self.current,
            "new": self.new, "notes": self.notes, "calls": calls, "root_script": script,
        })
    }
}

impl FirewallChange {
    pub fn calls(&self) -> Vec<Call> {
        vec![
            set_profile(Value::Object(self.after.profile.clone())),
            apply_profile(&self.before.name),
        ]
    }
}

pub fn set_profile(profile: Value) -> Call {
    Call::write(PROFILE, "set")
        .version(1)
        .arg("profile", profile)
        .arg("profile_applying", false)
}

pub fn apply_profile(name: &str) -> Call {
    Call::write(APPLY, "start")
        .version(1)
        .arg("name", name)
        .arg("profile_applying", false)
}

/// A change that is needed but not safe or not possible.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Refusal {
    pub change: Change,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub refused: Vec<Refusal>,
    /// The ransomware scan that was needed to decide about snapshots.
    pub scan: Option<Scan>,
}

impl Plan {
    pub fn refuse(&mut self, change: Change, target: impl Into<String>, reason: impl ToString) {
        self.refused.push(Refusal {
            change,
            target: target.into(),
            reason: reason.to_string(),
        });
    }
}

/// What the decisions about lock-outs are based on.
struct Session {
    host: String,
    account: String,
    log: Result<Log, String>,
    nas: Vec<IpAddr>,
}

impl Session {
    fn load(dsm: &dyn Dsm) -> Result<Self> {
        let info = dsm.session()?;
        Ok(Session {
            host: host_port(&info.origin).map(|(h, _)| h).unwrap_or_default(),
            account: info.account,
            log: signins::load(dsm, 24).map_err(|e| e.to_string()),
            nas: state::own_addresses(dsm).unwrap_or_default(),
        })
    }
    /// The addresses a firewall has to keep open for this computer.
    fn own(&self) -> Result<Vec<Ipv4Addr>, String> {
        let log = self.log.as_ref().map_err(Clone::clone)?;
        signins::this_computer(&log.entries, &self.account, &self.nas)
    }
    /// Why closing the ways in from the internet could cut this connection.
    fn remote(&self) -> Option<String> {
        if self.host.ends_with("quickconnect.to") {
            return Some("this connection itself goes through QuickConnect".into());
        }
        if self.host.parse().is_ok_and(|ip| !is_public(ip)) {
            return None;
        }
        match self.own() {
            Ok(_) => None,
            Err(e) => Some(format!(
                "this connection may depend on it ({e}); repeat this with the NAS's LAN address"
            )),
        }
    }
}

pub fn build(ctx: &Ctx, args: &Args) -> Result<Plan> {
    let dsm = &*ctx.dsm;
    let session = Session::load(dsm)?;
    let mut plan = Plan::default();
    snapshots::plan(ctx, args, &mut plan);
    type Part = fn(&Ctx, &Args, &Session, &mut Plan) -> Result<()>;
    let parts: [(Change, Part); 7] = [
        (Change::Packages, packages),
        (Change::Smb1, smb),
        (Change::Quickconnect, quickconnect),
        (Change::Router, router),
        (Change::Autoblock, autoblock),
        (Change::Admin, admin),
        (Change::Firewall, firewall),
    ];
    for (change, part) in parts {
        if args.wants(change)
            && let Err(e) = part(ctx, args, &session, &mut plan)
            && !e.is_unsupported()
        {
            plan.refuse(change, "", format!("cannot read the current setting: {e}"));
        }
    }
    plan.steps.sort_by_key(|s| s.change);
    Ok(plan)
}

fn packages(ctx: &Ctx, _: &Args, _: &Session, plan: &mut Plan) -> Result<()> {
    let dsm = &*ctx.dsm;
    let version = DsmVersion::load(dsm)?;
    for p in state::packages(dsm)? {
        let verdicts = advisories::package(&p.id, &p.version, &version);
        let bad = !verdicts.is_empty()
            && matches!(
                advisories::overall(&verdicts),
                State::Vulnerable | State::NoFix
            );
        if !bad || p.running == Some(false) {
            continue;
        }
        let fix = verdicts
            .iter()
            .rev()
            .find(|v| v.state == State::Vulnerable)
            .and_then(|v| v.fixed_in.as_deref());
        plan.steps.push(Step {
            change: Change::Packages,
            target: p.id.clone(),
            current: format!("{} is running", p.version),
            new: "stopped".into(),
            notes: vec![match fix {
                Some(f) => format!(
                    "whatever uses it stops working; update it to {f} or later in Package \
                     Center and start it again"
                ),
                None => "whatever uses it stops working; there is no fixed version".into(),
            }],
            action: Action::Calls(
                vec![
                    Call::write(PACKAGE_CONTROL, "stop")
                        .version(1)
                        .arg("id", p.id.as_str())
                        .timeout(180),
                ],
                Check::PackageStopped { id: p.id },
            ),
        });
    }
    Ok(())
}

fn smb(ctx: &Ctx, _: &Args, _: &Session, plan: &mut Plan) -> Result<()> {
    if state::smb(&*ctx.dsm)?.min == 0 {
        plan.steps.push(Step {
            change: Change::Smb1,
            target: "SMB".into(),
            current: "minimum protocol SMB1".into(),
            new: "minimum protocol SMB2, maximum SMB3".into(),
            notes: vec!["devices that only speak SMB1 lose access".into()],
            action: Action::Calls(
                vec![
                    Call::write(SMB, "set")
                        .version(3)
                        .arg("smb_min_protocol", 1)
                        .arg("smb_max_protocol", 3),
                ],
                Check::Smb2,
            ),
        });
    }
    Ok(())
}

fn quickconnect(ctx: &Ctx, _: &Args, session: &Session, plan: &mut Plan) -> Result<()> {
    const C: Change = Change::Quickconnect;
    let dsm = &*ctx.dsm;
    type Switch = (
        &'static str,
        fn(&dyn Dsm) -> Result<bool>,
        &'static str,
        u32,
        Check,
    );
    let switches: [Switch; 2] = [
        (
            "QuickConnect",
            state::quickconnect,
            QUICKCONNECT,
            2,
            Check::QuickconnectOff,
        ),
        (
            "port forwarding for QuickConnect",
            state::upnp,
            UPNP,
            1,
            Check::UpnpOff,
        ),
    ];
    for (target, read, api, version, check) in switches {
        match read(dsm) {
            Ok(false) => {}
            Err(e) if e.is_unsupported() => {}
            Err(e) => plan.refuse(C, target, e),
            Ok(true) => match session.remote() {
                Some(why) => plan.refuse(C, target, why),
                None => plan.steps.push(Step {
                    change: C,
                    target: target.into(),
                    current: "on".into(),
                    new: "off".into(),
                    notes: vec!["apps that use the QuickConnect ID need another address".into()],
                    action: Action::Calls(
                        vec![
                            Call::write(api, "set")
                                .version(version)
                                .arg("enabled", false),
                        ],
                        check,
                    ),
                }),
            },
        }
    }
    Ok(())
}

fn router(ctx: &Ctx, _: &Args, session: &Session, plan: &mut Plan) -> Result<()> {
    const C: Change = Change::Router;
    let Some(mut rules) = state::router_rules(&*ctx.dsm)? else {
        return Ok(());
    };
    let on = rules.iter().filter(|r| state::router_rule_on(r)).count();
    if on == 0 {
        return Ok(());
    }
    if let Some(why) = session.remote() {
        plan.refuse(C, "router rules", why);
        return Ok(());
    }
    let total = rules.len();
    for r in &mut rules {
        let Some(key) = state::router_switch(r) else {
            plan.refuse(C, "router rules", "the rules have an unknown form");
            return Ok(());
        };
        r[key] = switched_off(&r[key]);
    }
    plan.steps.push(Step {
        change: C,
        target: "router rules".into(),
        current: format!("{on} of {total} rules enabled"),
        new: "all disabled, none deleted".into(),
        notes: vec![
            "services that use these ports are no longer reachable from the internet; if you are \
             connected through a VPN that needs one of them, you lose this connection"
                .into(),
        ],
        action: Action::Calls(
            vec![
                Call::write(ROUTER, "save")
                    .version(1)
                    .arg("rules", rules)
                    .arg("task_id_suffix", "PF"),
            ],
            Check::RouterOff,
        ),
    });
    Ok(())
}

/// "Off" in the notation the rule uses for its switch.
fn switched_off(v: &Value) -> Value {
    match v {
        Value::Number(_) => json!(0),
        Value::String(s) => json!(match s.trim() {
            "yes" | "no" => "no",
            "true" | "false" => "false",
            _ => "0",
        }),
        _ => json!(false),
    }
}

fn autoblock(ctx: &Ctx, _: &Args, session: &Session, plan: &mut Plan) -> Result<()> {
    const C: Change = Change::Autoblock;
    if state::autoblock(&*ctx.dsm)?.0 {
        return Ok(());
    }
    let networks = match expected_ipv4(&ctx.config) {
        Ok(n) => n,
        Err(e) => {
            plan.refuse(C, "auto block", e);
            return Ok(());
        }
    };
    let mut allow: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
    let own = session.own().unwrap_or_default();
    for ip in own
        .iter()
        .filter(|ip| !networks.iter().any(|n| n.contains(*ip)))
    {
        allow.push(ip.to_string());
    }
    let incident = &ctx.config.incident;
    if incident.autoblock_allow_loopback {
        allow.push("127.0.0.1".into());
    }
    let (attempts, minutes) = (
        incident.autoblock_attempts,
        incident.autoblock_within_minutes,
    );
    // The allow list comes first: nobody may be blocked between the two calls.
    let mut calls = Vec::new();
    if !allow.is_empty() {
        calls.push(
            Call::write(format!("{AUTOBLOCK}.Rules"), "create")
                .version(1)
                .arg("type", "allow")
                .arg("block_days", 0)
                .arg("overwrite", true)
                .arg("ip", allow.clone()),
        );
    }
    calls.push(
        Call::write(AUTOBLOCK, "set")
            .version(1)
            .arg("enable", true)
            .arg("attempts", attempts)
            .arg("within_mins", minutes)
            .arg("enable_expire", false)
            .arg("expire_day", 0),
    );
    plan.steps.push(Step {
        change: C,
        target: "auto block".into(),
        current: "off".into(),
        new: format!(
            "on after {attempts} failed sign-ins within {minutes} minutes; never for {}",
            allow.join(", ")
        ),
        notes: vec![],
        action: Action::Calls(calls, Check::Autoblock { attempts, allow }),
    });
    Ok(())
}

fn admin(ctx: &Ctx, _: &Args, session: &Session, plan: &mut Plan) -> Result<()> {
    const C: Change = Change::Admin;
    // DSM refuses this in a normal session, also to administrators.
    const SCRIPT: &str = "/usr/syno/bin/synowebapi --exec api=SYNO.Core.User method=set version=1 \
                          name='\"admin\"' expired='\"now\"'\n";
    let dsm = &*ctx.dsm;
    let users = state::users(dsm)?;
    if !users
        .iter()
        .any(|u| u.name == "admin" && u.expired != "now")
    {
        return Ok(());
    }
    if session.account.is_empty() {
        plan.refuse(
            C,
            "admin",
            "it is not known which account this session uses",
        );
        return Ok(());
    }
    if session.account.eq_ignore_ascii_case("admin") {
        plan.refuse(
            C,
            "admin",
            "nasctl is signed in as admin; use another administrator",
        );
        return Ok(());
    }
    let members = state::administrators(dsm)?;
    let other = users.iter().find(|u| {
        u.name != "admin" && u.enabled() && members.iter().any(|m| m.eq_ignore_ascii_case(&u.name))
    });
    let Some(other) = other else {
        plan.refuse(
            C,
            "admin",
            "there is no other enabled administrator; create one and sign in with it first",
        );
        return Ok(());
    };
    plan.steps.push(Step {
        change: C,
        target: "admin".into(),
        current: "enabled".into(),
        new: "disabled".into(),
        notes: vec![format!("{} remains as an administrator", other.name)],
        action: Action::Root(SCRIPT.into(), Check::AdminOff),
    });
    Ok(())
}

fn firewall(ctx: &Ctx, args: &Args, session: &Session, plan: &mut Plan) -> Result<()> {
    const C: Change = Change::Firewall;
    let fw = firewall::load(&*ctx.dsm)?;
    let adapters = fw.adapters.as_deref().unwrap_or(&[]);
    if fw.enabled && firewall::openings(&fw.profile, adapters).is_empty() {
        return Ok(());
    }
    let mut refuse = |why: String| {
        plan.refuse(C, "firewall", why);
        Ok(())
    };
    let networks = match expected_ipv4(&ctx.config) {
        Ok(n) => n,
        Err(e) => return refuse(e),
    };
    let mut notes = vec![
        "nobody else gets in, also not to web services, to a VPN server on the NAS or over IPv6; \
         if you are connected through such a VPN, you lose this connection"
            .to_string(),
    ];
    let own = match session.own() {
        Ok(own) => own,
        Err(e) if !args.force_firewall => {
            return refuse(format!(
                "{e}. The firewall could shut this computer out; --force-firewall does it anyway"
            ));
        }
        Err(e) => {
            notes.push(format!("forced, although {e}: you may be shut out"));
            let log = session.log.as_ref().map(|l| l.entries.as_slice());
            signins::usable_anyway(log.unwrap_or(&[]), &session.account)
        }
    };
    let after = match firewall::harden(&fw, &own, &networks) {
        Ok(a) => a,
        Err(e) => return refuse(e),
    };
    // Nothing this program could improve, e.g. a rule for a country.
    if after.changes.is_empty() {
        return Ok(());
    }
    plan.steps.push(Step {
        change: C,
        target: format!("profile {}", fw.name),
        current: if fw.enabled { "on, but open" } else { "off" }.into(),
        new: after.changes.join("; "),
        notes,
        action: Action::Firewall(Box::new(FirewallChange {
            before: fw,
            after,
            own,
            networks,
        })),
    });
    Ok(())
}
