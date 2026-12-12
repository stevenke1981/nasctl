use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::{Outcome, safe};

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let info = ctx.dsm.session()?;
    let account = match info.account.as_str() {
        "" => "unknown account".to_string(),
        a => safe(a),
    };
    let text = format!(
        "{account} at {} (from: {})\n",
        safe(&info.origin),
        safe(&info.credential_source)
    );
    Ok(Outcome::new(info, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_account_address_and_source() {
        let o = run(&crate::testing::FakeDsm::new().ctx(), &Args {}).unwrap();
        assert_eq!(o.text, "ops at https://192.0.2.10:5001 (from: test)\n");
        assert_eq!(o.data["account"], "ops");
    }
}
