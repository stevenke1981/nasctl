//! `incident fix`: audit, plan, one confirmation, apply, audit again.
mod apply;
mod plan;
mod session;
mod snapshots;

use super::address::Connect;
use super::audit::{self, Options, needs_attention};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use plan::{Action, Change, Plan};
use serde_json::json;

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// Make only these changes
    #[arg(long, value_enum, value_delimiter = ',', value_name = "CHANGE")]
    pub only: Vec<Change>,
    /// Leave these changes out
    #[arg(long, value_enum, value_delimiter = ',', value_name = "CHANGE")]
    pub skip: Vec<Change>,
    /// Show what would change and change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Let a retention delete old snapshots although encrypted files were found, the search for
    /// them was incomplete, or snapshots exist that it would delete right away
    #[arg(long)]
    pub accept_snapshot_rotation: bool,
    /// Turn the firewall on although the address of this computer is not known for certain. You
    /// may shut yourself out
    #[arg(long)]
    pub force_firewall: bool,
}

impl Args {
    fn wants(&self, change: Change) -> bool {
        (self.only.is_empty() || self.only.contains(&change)) && !self.skip.contains(&change)
    }
}

pub fn run(ctx: &Ctx, args: &Args, connect: Connect) -> Result<Outcome> {
    check_config(ctx)?;
    let mut options = Options::default();
    let before = audit::run(ctx, &options, connect)?;
    let plan = plan::build(ctx, args)?;
    let shown = describe(&plan);
    // Encrypted files are not something a change can fix, so they decide the exit status too.
    let traces = plan.scan.as_ref().filter(|s| s.count > 0);
    let notice = traces.map_or(String::new(), |s| {
        format!(
            "ATTENTION: {}.\nFiles may still be being encrypted: do not switch the NAS off and \
             run `nasctl incident contain` first.\n\n",
            safe(&s.describe())
        )
    });
    let mut data = json!({
        "dry_run": args.dry_run,
        "plan": plan.steps.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
        "refused": plan.refused,
        "scan": plan.scan,
        "before": before,
        "results": [],
        "after": null,
    });
    if args.dry_run || plan.steps.is_empty() {
        let text = format!("{}{notice}{shown}", audit::render(&before) + "\n");
        let attention = needs_attention(&before) || traces.is_some() || !plan.refused.is_empty();
        return Ok(Outcome::new(data, text).with_exit(attention.into()));
    }
    eprintln!("{notice}{shown}");
    ctx.confirm(&format!("Make these {} changes?", plan.steps.len()))?;
    let results = apply::run(ctx, &plan, connect);
    options.fresh_schedules = plan
        .steps
        .iter()
        .zip(&results)
        .filter(|(s, r)| r.ok && matches!(s.change, Change::Snapshots | Change::SnapshotLock))
        .map(|(s, _)| s.target.clone())
        .collect();
    let mut text = notice;
    for r in &results {
        let mark = if r.ok { "done  " } else { "FAILED" };
        text += &format!(
            "{mark}  {} {}: {}\n",
            name(r.change),
            safe(&r.target),
            safe(&r.message)
        );
    }
    text += &refusals(&plan);
    text.push('\n');
    // What was done is reported even if the NAS cannot be reached any more.
    let remains = match audit::run(ctx, &options, connect) {
        Ok(after) => {
            data["after"] = json!(after);
            text += &audit::render(&after);
            needs_attention(&after)
        }
        Err(e) => {
            data["after"] = json!({ "error": e.to_string() });
            text += &format!("The audit afterwards failed: {}\n", safe(&e.to_string()));
            true
        }
    };
    data["results"] = json!(results);
    let failed = results.iter().any(|r| !r.ok) || !plan.refused.is_empty();
    Ok(Outcome::new(data, text).with_exit((failed || remains || traces.is_some()).into()))
}

/// Values that would delete snapshots at once or block everybody.
fn check_config(ctx: &Ctx) -> Result<()> {
    let (s, i) = (&ctx.config.snapshots, &ctx.config.incident);
    let wrong = |what: &str| Err(Error::Usage(format!("configuration: {what}")));
    if s.retain_days == 0 {
        return wrong("snapshots.retain_days must be at least 1");
    }
    if s.hour > 23 || s.minute > 59 {
        return wrong("snapshots.hour and snapshots.minute must be a time of day");
    }
    if i.autoblock_attempts == 0 || i.autoblock_within_minutes == 0 {
        return wrong(
            "incident.autoblock_attempts and autoblock_within_minutes must be at least 1",
        );
    }
    Ok(())
}

fn name(change: Change) -> String {
    serde_json::to_value(change)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn describe(plan: &Plan) -> String {
    let mut out = String::new();
    for (i, s) in plan.steps.iter().enumerate() {
        out += &format!(
            "{}. {} {}: {} -> {}\n",
            i + 1,
            name(s.change),
            safe(&s.target),
            safe(&s.current),
            safe(&s.new)
        );
        for n in &s.notes {
            out += &format!("   note: {}\n", safe(n));
        }
        let calls = match &s.action {
            Action::Calls(c, _) => c.clone(),
            Action::Firewall(f) => f.calls(),
            Action::Root(script, _) => {
                out += &format!("   root: {}\n", safe(script.trim()));
                vec![]
            }
        };
        for c in calls {
            let params = serde_json::Value::Object(c.params.clone());
            out += &format!("   call: {} {}\n", c.label(), safe(&params.to_string()));
        }
    }
    if plan.steps.is_empty() {
        out += "Nothing to change.\n";
    }
    out + &refusals(plan)
}

fn refusals(plan: &Plan) -> String {
    plan.refused
        .iter()
        .map(|r| {
            format!(
                "not done  {} {}: {}\n",
                name(r.change),
                safe(&r.target),
                safe(&r.reason)
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
