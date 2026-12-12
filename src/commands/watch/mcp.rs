//! `mcp`: a Model Context Protocol server on stdio that offers the read-only commands as tools.
//!
//! The tools are not written out: [`tools`] reads the command line definition (clap), so a
//! command has one definition for the command line and for its tool. Every call runs on a
//! connection that refuses writes, whatever the command does.
mod protocol;
mod scrub;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_limits;
mod tools;

use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::Outcome;
use serde_json::json;
use std::io::IsTerminal;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    // A connection of its own, signed in once for the whole session; `Server` makes it
    // read-only.
    let ctx = Ctx::new(ctx.config.clone(), false, true)?;
    let mut server = protocol::Server::new(ctx);
    if std::io::stdin().is_terminal() {
        eprintln!(
            "nasctl mcp: waiting for JSON-RPC messages on stdin. This is a protocol server for \
             MCP clients, see docs/mcp.md."
        );
    }
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    let served = server.serve(stdin, stdout)?;
    Ok(Outcome::new(json!({ "requests": served }), ""))
}
