use super::Surroundings;
use crate::config::Source;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use serde_json::json;

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// Store the password in the system's credential store
    #[arg(long)]
    pub save: bool,
    /// Have DSM trust this computer, so that later sign-ins need no 2-step code
    #[arg(long)]
    pub trust_device: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Surroundings::system()?)
}

pub fn run_with(ctx: &Ctx, args: &Args, around: &Surroundings) -> Result<Outcome> {
    let mut config = ctx.config.clone();
    config.session.trust_device |= args.trust_device;
    let (info, password) = around.dsm(&config, ctx.no_input).sign_in(true)?;
    let trusted = around.state.device(&info.origin, &info.account).is_some();
    let mut text = format!(
        "Signed in to {} as {}; the session is kept until `nasctl logout` or DSM's timeout.\n",
        info.origin,
        safe(&info.account)
    );
    if args.trust_device && !trusted {
        text += "DSM did not trust this computer; it does so only after a 2-step code.\n";
    }
    if args.save {
        let service = &config.auth.keyring_service;
        around
            .vault
            .set(service, &info.account, &password)
            .map_err(|e| Error::failed(format!("signed in, but the password is not saved: {e}")))?;
        text += "The password is in the system's credential store.\n";
        let used = match config.auth.source {
            Source::Auto => config.auth.password_command.is_empty(),
            source => source == Source::Keyring,
        };
        if !used {
            text += "It is not used yet: set auth.source = \"keyring\".\n";
        }
    }
    let data = json!({
        "origin": info.origin,
        "account": info.account,
        "credential_source": info.credential_source,
        "session_kept": true,
        "password_saved": args.save,
        "trusted_device": trusted,
    });
    Ok(Outcome::new(data, text))
}
