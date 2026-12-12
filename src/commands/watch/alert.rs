//! `alert`: one pass over the checks. Conditions are true now; events happened since the last
//! run and need the baseline in `state_dir()`. What cannot be read is a finding of its own and
//! is never counted as fine. With `--push` the changes go to a webhook.
mod clock;
mod conditions;
mod events;
mod finding;
mod folders;
mod push;
mod render;
mod signins;
mod state;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_checks;
#[cfg(test)]
mod tests_events;
#[cfg(test)]
mod tests_push;
#[cfg(test)]
mod tests_review;
mod webhook;

use self::finding::{Finding, Kind, Level};
use self::state::{DiskState, LastFailure, Lock, Paths, State, signin_pause};
use self::webhook::{Sender, Webhook};
use crate::config::state_dir;
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::text;
use crate::outcome::Outcome;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Look for outside sign-ins since this time, not since the last run
    ///
    /// TIME is NAS time such as `2026-12-13 08:00`, or an age such as `30m`, `2h` or `1d`.
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Failed sign-ins in the window above which an alert is raised
    #[arg(long, value_name = "N", default_value_t = 20)]
    pub failed_threshold: u64,
    /// Window for the failed sign-ins, in minutes
    #[arg(long, value_name = "MINUTES", default_value_t = 60)]
    pub window: u64,
    /// Do not write the baseline: look without consuming the events of the next run
    #[arg(long, conflicts_with = "push")]
    pub no_update: bool,
    /// Send what changed to the webhook in `alert.webhook_file`
    #[arg(long)]
    pub push: bool,
}

/// What a run depends on besides the NAS. Tests replace all of it.
pub(crate) struct Env<'a> {
    pub state_dir: PathBuf,
    /// Seconds since 1970, this computer's clock.
    pub now: i64,
    pub sender: Option<&'a dyn Sender>,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    check_args(args)?;
    // The webhook file is read before anything is sent to the NAS: a typo fails at once.
    let hook = if args.push {
        Some(Webhook::from_config(&ctx.config)?)
    } else {
        None
    };
    let env = Env {
        state_dir: state_dir()?,
        now: clock::now_epoch(),
        sender: hook.as_ref().map(|h| h as &dyn Sender),
    };
    run_with(ctx, args, &env)
}

fn check_args(args: &Args) -> Result<()> {
    if !(1..=10_080).contains(&args.window) {
        return Err(Error::Usage(
            "--window must be between 1 and 10080 minutes".into(),
        ));
    }
    if let Some(s) = &args.since {
        parse_since(s)?;
    }
    Ok(())
}

enum SinceArg {
    At(String),
    Ago(i64),
}

fn parse_since(text: &str) -> Result<SinceArg> {
    if let Some(secs) = clock::parse_relative(text) {
        return Ok(SinceArg::Ago(secs));
    }
    clock::parse_nas_time(text)
        .map(|t| SinceArg::At(clock::format_nas_time(t)))
        .ok_or_else(|| {
            Error::Usage(format!(
                "--since {text:?} is neither a time like \"2026-12-13 08:00\" nor 30m, 2h or 1d"
            ))
        })
}

/// Everything one pass learned, before anything is stored or sent.
#[derive(Default)]
struct Collected {
    findings: Vec<Finding>,
    /// Facts for the next baseline. `None`: could not be read, keep the old value.
    boot: Option<i64>,
    disks: Option<BTreeMap<String, DiskState>>,
    nas_time: Option<String>,
    /// The sign-in log was read completely; only then does `nas_time` move.
    log_covered: bool,
    seen: Vec<String>,
    /// The NAS could not be reached at all: the exit status that says why.
    aborted: Option<u8>,
}

pub(crate) fn run_with(ctx: &Ctx, args: &Args, env: &Env) -> Result<Outcome> {
    let since_arg = args.since.as_deref().map(parse_since).transpose()?;
    let sender = match (args.push, env.sender) {
        (true, Some(s)) => Some(s),
        (true, None) => return Err(Error::failed("--push without a webhook")),
        (false, _) => None,
    };
    let paths = Paths::new(&env.state_dir, &ctx.config);
    let _lock = if args.no_update {
        None
    } else {
        Some(Lock::acquire(&paths.lock)?)
    };
    let loaded = State::load(&paths.state, env.now, !args.no_update)?;
    let paused = paused_run(ctx, &loaded.state, env.now);
    let tried = paused.is_none();
    let mut c = paused.unwrap_or_else(|| {
        collect(
            ctx,
            args,
            env,
            &loaded.state,
            !loaded.first_run,
            since_arg.as_ref(),
        )
    });
    if let Some(note) = &loaded.corrupt {
        let name = &ctx.config.nas.name;
        c.findings.push(Finding::event(
            "state",
            Level::Warning,
            "state_corrupt",
            name,
            note.as_str(),
        ));
    }
    finding::sort(&mut c.findings);

    let unread_groups: BTreeSet<String> = c
        .findings
        .iter()
        .filter(|f| f.unreadable)
        .map(|f| f.group.clone())
        .collect();
    let aborted = c.aborted.is_some();
    let unread = move |g: &str| aborted || unread_groups.contains(g);

    let mut next = loaded.state.clone();
    if !aborted {
        apply_facts(&mut next, &c, env.now);
    }
    if tried {
        track_signin(&mut next, &c, env.now);
    }
    // A manual run uses up the events of the baseline; the push job must still hear of them.
    let queue = !args.push && !args.no_update && !ctx.config.alert.webhook_file.trim().is_empty();
    if queue {
        push::queue_events(&mut next, &c.findings, env.now);
    }
    let push = match sender {
        Some(s) => push_changes(
            &mut next,
            &c.findings,
            s,
            &ctx.config.nas.name,
            &unread,
            env.now,
        ),
        None => json!({"requested": false}),
    };
    let push_failed = push["status"] == "failed";
    let state_result = if args.no_update {
        Ok(false)
    } else {
        next.save(&paths.state).map(|()| true)
    };

    let attention = c.findings.iter().any(Finding::needs_attention);
    let mut exit = u8::from(attention || push_failed || state_result.is_err());
    if let Some(code) = c.aborted {
        exit = code;
    }
    let state_json = match &state_result {
        Ok(written) => json!({"written": written}),
        Err(e) => json!({"written": false, "error": e.to_string()}),
    };
    let count = |l: Level| c.findings.iter().filter(|f| f.level == l).count();
    let data = json!({
        "nas": ctx.config.nas.name,
        "checked_at": clock::rfc3339(env.now),
        "first_run": loaded.first_run,
        "counts": {
            "critical": count(Level::Critical),
            "warning": count(Level::Warning),
            "info": count(Level::Info),
        },
        "findings": c.findings,
        "push": push,
        "state": state_json,
    });
    let text = render::text(&render::View {
        nas: &ctx.config.nas.name,
        findings: &c.findings,
        first_run: loaded.first_run,
        push: &push,
        state: &state_json,
        aborted,
    });
    Ok(Outcome { data, text, exit })
}

/// The access errors that make every other check pointless, as a finding.
fn access_finding(name: &str, e: &Error) -> Option<Finding> {
    let code = match e {
        Error::Unreachable(_) => "nas_unreachable",
        Error::SignIn(_) => "signin_rejected",
        Error::AutoBlocked => "auto_blocked",
        Error::CertificateChanged { .. } => "certificate_changed",
        Error::NeedInput { .. } => "access_unavailable",
        _ => return None,
    };
    let message = format!("no check could run: {e}");
    let mut f = Finding::condition("access", Level::Critical, code, name, message);
    f.unreadable = true;
    Some(f)
}

fn collect(
    ctx: &Ctx,
    args: &Args,
    env: &Env,
    previous: &State,
    has_baseline: bool,
    since_arg: Option<&SinceArg>,
) -> Collected {
    let dsm: &dyn Dsm = &*ctx.dsm;
    let config = &ctx.config;
    let name = config.nas.name.as_str();
    let mut c = Collected::default();

    let info = dsm.call(&Call::read("SYNO.Core.System", "info").version(1));
    if let Err(e) = &info
        && let Some(f) = access_finding(name, e)
    {
        c.findings.push(f);
        c.aborted = Some(e.exit_code());
        return c;
    }
    c.findings.extend(conditions::firewall(dsm));
    c.findings.extend(conditions::dsm_version(&info, config));
    c.findings.extend(conditions::update_offered(dsm));
    let (found, view) = conditions::storage(dsm);
    c.findings.extend(found);
    c.findings.extend(conditions::ups(dsm));
    c.findings.extend(conditions::packages(dsm, config));
    c.findings.extend(folders::check(dsm, config, env.now));
    c.findings.extend(conditions::snapshots(dsm, config));

    // The clock and uptime come from the same call as the DSM version, which reported its
    // failure already.
    let mut nas_now = None;
    let mut boot = None;
    if let Ok(v) = &info {
        let shown = text(v, "time");
        nas_now = clock::parse_nas_time(&shown);
        if nas_now.is_none() {
            let why = format!("cannot understand the NAS time {shown:?}");
            c.findings.push(Finding::unreadable(
                "clock",
                "clock",
                "nas time",
                "the NAS clock",
                why,
            ));
        }
        match events::boot_epoch(v, env.now) {
            Ok(b) => boot = Some(b),
            Err(why) => c.findings.push(Finding::unreadable(
                "uptime",
                "uptime",
                name,
                "the uptime",
                why,
            )),
        }
    }
    c.boot = boot;

    let baseline = has_baseline.then_some(previous);
    let restarted = match (baseline, boot) {
        (Some(b), Some(boot)) if events::restarted(b.boot, boot) => {
            c.findings.push(events::restart_event(name, boot, env.now));
            true
        }
        _ => false,
    };

    if let Some(disks) = &view.disks {
        if let Some(b) = baseline {
            c.findings.extend(events::disks_gone(&b.disks, disks));
        }
        let read = events::read_power_cycles(dsm, disks, baseline.map(|b| &b.disks), restarted);
        c.findings.extend(read.findings);
        c.disks = Some(
            disks
                .iter()
                .map(|d| {
                    let kept = previous.disks.get(&d.id).and_then(|s| s.power_cycles);
                    let state = DiskState {
                        name: d.name.clone(),
                        power_cycles: read.counts.get(&d.id).copied().or(kept),
                    };
                    (d.id.clone(), state)
                })
                .collect(),
        );
    }

    let since = match (since_arg, baseline) {
        (Some(arg), _) => {
            let given = match arg {
                SinceArg::At(t) => Some(t.clone()),
                SinceArg::Ago(s) => nas_now.map(|n| clock::format_nas_time(n - s)),
            };
            // Never later than the baseline, or the sign-ins between the two would be lost
            // when this run moves the baseline.
            let last = baseline.and_then(|b| b.nas_time.clone());
            match (given, last) {
                (Some(g), Some(l)) => signins::Since::At(g.min(l)),
                (Some(g), None) => signins::Since::At(g),
                (None, _) => signins::Since::Unknown(
                    "the NAS clock is unknown, so --since cannot be placed".into(),
                ),
            }
        }
        // No clock time was ever stored (the first run could not read the log): that is a
        // first run for the sign-ins, or it would never be anything else.
        (None, Some(b)) => b
            .nas_time
            .clone()
            .map_or(signins::Since::Never, signins::Since::At),
        (None, None) => signins::Since::Never,
    };
    let scan = signins::scan(&signins::Input {
        dsm,
        config,
        window_minutes: args.window,
        threshold: args.failed_threshold,
        nas_now,
        since,
        seen: &previous.reported_signins,
    });
    c.findings.extend(scan.findings);
    c.log_covered = scan.covered;
    c.nas_time = nas_now.map(clock::format_nas_time);

    // Keys of reported sign-ins are kept for an hour before the next run's start.
    let mut seen = previous.reported_signins.clone();
    seen.extend(scan.seen);
    if let (true, Some(n)) = (scan.covered, nas_now) {
        let cutoff = clock::format_nas_time(n - 3600);
        seen.retain(|k| k.get(..19).is_some_and(|t| t >= cutoff.as_str()));
    }
    seen.sort();
    seen.dedup();
    let excess = seen.len().saturating_sub(5000);
    seen.drain(..excess);
    c.seen = seen;
    c
}

/// While sign-ins are refused, unattended runs wait instead of trying again and again: every
/// attempt with a wrong password counts against DSM's auto block. A run in a terminal tries.
fn paused_run(ctx: &Ctx, state: &State, now: i64) -> Option<Collected> {
    let (at, last) = (state.signin_retry_at?, state.signin_last.as_ref()?);
    if !ctx.no_input || now >= at {
        return None;
    }
    let message = format!(
        "{} Not trying again until {} UTC; run nasctl in a terminal to try now.",
        last.message,
        clock::rfc3339(at)
    );
    let mut f = Finding::condition(
        "access",
        Level::Critical,
        &last.code,
        &ctx.config.nas.name,
        message,
    );
    f.unreadable = true;
    Some(Collected {
        findings: vec![f],
        aborted: Some(last.exit),
        ..Collected::default()
    })
}

/// Counts refused sign-ins (exit 4 and 5) and sets the pause; a sign-in that worked resets it.
/// Other failures (unreachable, certificate) say nothing about the password.
fn track_signin(next: &mut State, c: &Collected, now: i64) {
    match c.aborted {
        Some(exit @ (4 | 5)) => {
            next.signin_failures = next.signin_failures.saturating_add(1);
            next.signin_retry_at = Some(now + signin_pause(next.signin_failures));
            next.signin_last = c.findings.first().map(|f| LastFailure {
                code: f.code.clone(),
                exit,
                message: f.message.clone(),
            });
        }
        Some(_) => {}
        None => {
            next.signin_failures = 0;
            next.signin_retry_at = None;
            next.signin_last = None;
        }
    }
}

/// Moves the baseline to what this run saw. What could not be read keeps its old value.
fn apply_facts(next: &mut State, c: &Collected, now: i64) {
    next.last_run = Some(now);
    if c.boot.is_some() {
        next.boot = c.boot;
    }
    if let Some(d) = &c.disks {
        next.disks = d.clone();
    }
    if c.log_covered && c.nas_time.is_some() {
        next.nas_time = c.nas_time.clone();
    }
    next.reported_signins = c.seen.clone();
}

fn push_changes(
    next: &mut State,
    findings: &[Finding],
    sender: &dyn Sender,
    nas: &str,
    unread: &dyn Fn(&str) -> bool,
    now: i64,
) -> Value {
    let events_now: Vec<Finding> = findings
        .iter()
        .filter(|f| f.kind == Kind::Event)
        .cloned()
        .collect();
    let plan = push::plan(next, findings, &events_now, unread, now);
    let counts = json!({
        "new": plan.new.len(),
        "reminders": plan.reminders.len(),
        "events": plan.events.len(),
        "resolved": plan.resolved.len(),
        "heartbeat": plan.heartbeat,
    });
    let result = if plan.is_empty() {
        Ok("nothing_to_send")
    } else {
        sender
            .send(&push::body(nas, &plan, next.dropped_events, now))
            .map(|()| "sent")
    };
    let delivered = result.is_ok();
    push::apply(next, findings, &plan, unread, delivered, now);
    let mut out = json!({"requested": true, "counts": counts});
    match result {
        Ok(status) => out["status"] = json!(status),
        Err(e) => {
            out["status"] = json!("failed");
            out["error"] = json!(e.to_string());
        }
    }
    out
}
