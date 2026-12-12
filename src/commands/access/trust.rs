use super::Surroundings;
use crate::context::Ctx;
use crate::dsm::origin::Origin;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, table};
use serde_json::json;

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// Forget the certificate of this address; the next connection trusts the one it gets
    #[arg(long, value_name = "ORIGIN")]
    pub reset: Option<String>,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Surroundings::system()?)
}

pub fn run_with(ctx: &Ctx, args: &Args, around: &Surroundings) -> Result<Outcome> {
    if let Some(text) = &args.reset {
        let origin = Origin::parse(text)?.to_string();
        if !around.state.remove_pin(&origin)? {
            return Err(Error::failed(format!(
                "no certificate of {origin} is stored"
            )));
        }
        let text = format!(
            "Forgot the certificate of {origin}. Connect next from a network you trust, and \
             compare the fingerprint that is shown with the one in DSM.\n"
        );
        return Ok(Outcome::new(json!({ "reset": origin }), text));
    }
    let pins = around.state.pins()?;
    let mut text = String::new();
    if ctx.config.tls.verify {
        text += "tls.verify is on: certificates are checked by the system; pins are not used.\n";
    }
    if pins.is_empty() {
        text += "No certificate is stored yet.\n";
    } else {
        let mut rows = vec![["ADDRESS", "SINCE", "SHA-256"].map(String::from).to_vec()];
        for (origin, pin) in &pins {
            rows.push(vec![
                origin.clone(),
                pin.first_seen.clone(),
                pin.sha256.clone(),
            ]);
        }
        text += &table(&rows);
    }
    let data = json!({ "verify": ctx.config.tls.verify, "certificates": pins });
    Ok(Outcome::new(data, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{Environment, vault::SystemVault};
    use crate::dsm::state::StateDir;
    use std::sync::Arc;

    #[test]
    fn lists_and_forgets_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let around = Surroundings {
            environment: Environment::default(),
            vault: Arc::new(SystemVault),
            state: StateDir::new(dir.path()),
        };
        let ctx = crate::testing::FakeDsm::new().ctx();
        let list = || run_with(&ctx, &Args::default(), &around).unwrap().text;
        assert!(list().contains("No certificate"));
        let state = &around.state;
        state
            .add_pin("https://192.0.2.10:5001", "AA:BB".into())
            .unwrap();
        assert!(list().contains("AA:BB"));
        let reset = |origin: &str| {
            let reset = Some(origin.to_string());
            run_with(&ctx, &Args { reset }, &around)
        };
        assert_eq!(reset("nas").unwrap_err().exit_code(), 2);
        assert_eq!(reset("https://192.0.2.11:5001").unwrap_err().exit_code(), 1);
        reset("HTTPS://192.0.2.10:5001/").unwrap();
        assert!(list().contains("No certificate"));
    }
}
