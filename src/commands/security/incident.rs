//! `nasctl incident`: without a subcommand the read-only audit.
use super::address::connect;
use super::audit::{self, Options};
use super::{contain, fix};
use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::Outcome;

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
    #[command(subcommand)]
    pub action: Option<Action>,
    /// Judge the sign-ins of the last N hours
    #[arg(long, default_value_t = 24, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=8760))]
    pub hours: u32,
    /// Warn above this many failed sign-ins
    #[arg(long, default_value_t = 20, value_name = "N")]
    pub failed_threshold: u64,
    /// Test whether DSM and file ports answer on the public address
    #[arg(long)]
    pub probe: bool,
    /// Search the shared folders for encrypted files and ransom notes
    #[arg(long)]
    pub scan: bool,
    /// Look for malware with one read-only script that runs as root
    #[arg(long)]
    pub deep: bool,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// Plan, confirm and apply changes that close the known ways in
    Fix(fix::Args),
    /// Freeze the processes that encrypt files, without losing the keys in their memory
    Contain(contain::Args),
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.action {
        Some(Action::Fix(a)) => fix::run(ctx, a, &connect),
        Some(Action::Contain(a)) => contain::run(ctx, a),
        None => {
            let options = Options {
                hours: args.hours,
                failed_threshold: args.failed_threshold,
                probe: args.probe,
                scan: args.scan,
                deep: args.deep,
                fresh_schedules: vec![],
            };
            let items = audit::run(ctx, &options, &connect)?;
            let exit = audit::needs_attention(&items).into();
            let text = audit::render(&items);
            Ok(Outcome::new(serde_json::json!({ "items": items }), text).with_exit(exit))
        }
    }
}
