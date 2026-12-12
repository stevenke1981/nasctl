use super::Surroundings;
use crate::context::Ctx;
use crate::credentials::Provider;
use crate::error::Result;
use crate::outcome::{Outcome, safe};
use serde_json::json;

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// Also delete the stored password and the trusted-device token
    #[arg(long)]
    pub forget: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Surroundings::system()?)
}

/// Never signs in. What is stored on this computer is deleted even when DSM cannot be reached.
pub fn run_with(ctx: &Ctx, args: &Args, around: &Surroundings) -> Result<Outcome> {
    let config = &ctx.config;
    let account = around
        .credentials(&config.auth, true)
        .known_account()
        .or_else(|| around.state.session().map(|s| s.account));
    let ended = around.dsm(config, true).end_kept_session()?;
    let (mut text, mut exit) = match &ended {
        None => ("There was no kept session.\n".to_string(), 0),
        Some(Ok(())) => ("Signed out.\n".to_string(), 0),
        Some(Err(e)) => (
            format!(
                "The session is deleted here, but DSM did not confirm the sign-out ({}). It \
                 ends with DSM's own timeout.\n",
                safe(&e.to_string())
            ),
            1,
        ),
    };
    let (mut password, mut device) = (false, false);
    if args.forget {
        device = around.state.remove_devices()?;
        match &account {
            Some(a) => password = around.vault.delete(&config.auth.keyring_service, a)?,
            None => {
                text += "The account is not known, so no stored password was looked for.\n";
                exit = 1;
            }
        }
        if password {
            text += "Deleted the stored password.\n";
        }
        if device {
            text += "Deleted the trusted-device token.\n";
        }
    }
    let data = json!({
        "had_session": ended.is_some(),
        "signed_out": matches!(ended, Some(Ok(()))),
        "password_deleted": password,
        "device_token_deleted": device,
    });
    Ok(Outcome::new(data, text).with_exit(exit))
}
