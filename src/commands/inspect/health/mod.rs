//! `nasctl health`: problems first. Every part is read on its own, so one that fails to answer
//! shows up as unreadable and the rest of the report is still there.
pub(crate) mod parts;
#[cfg(test)]
mod tests;

use super::beep::Beep;
use super::finding::{Finding, render, unreadable, verdict, worst};
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::Result;
use crate::model::storage::Storage;
use crate::model::system::Utilization;
use crate::outcome::Outcome;
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let mut findings: Vec<Finding> = Vec::new();
    match Storage::load(dsm) {
        Ok(s) => findings.extend(parts::storage(&s)),
        Err(e) => findings.push(unreadable("storage", "pools, volumes and disks", &e)),
    }
    findings.push(parts::ups(
        dsm.call(&Call::read("SYNO.Core.ExternalDevice.UPS", "get").version(1)),
    ));
    findings.push(parts::beep(Beep::load(dsm)));
    findings.extend(parts::resources(Utilization::load(dsm)));

    let level = worst(&findings);
    let text = format!("{}\n\n{}", verdict(level), render(&findings));
    Ok(Outcome::new(
        json!({"level": level, "verdict": verdict(level), "findings": findings}),
        text,
    )
    .with_exit(level.exit()))
}
