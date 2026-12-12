use super::{read_script, safe_lines, secrets};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use crate::root::RootJob;
use serde_json::json;
use std::path::PathBuf;

/// Exits with the script's own status; 124 means that it was stopped at the timeout. Needs
/// `deploy.stage_dir`. With `-` the script is read from standard input, which then cannot answer
/// the question: add --yes.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// `/bin/sh` script on this computer; `-` reads it from standard input
    pub file: PathBuf,
    /// Seconds after which the script and everything it started is stopped
    #[arg(long, default_value_t = 300, value_name = "SECONDS",
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub timeout: u64,
    /// Run it although it seems to contain a password, token or key
    #[arg(long)]
    pub force: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let script = read_script(&args.file)?;
    let suspicious = secrets::lines(&script);
    if !suspicious.is_empty() && !args.force {
        let lines: Vec<String> = suspicious.iter().map(usize::to_string).collect();
        return Err(Error::Usage(format!(
            "line {} seems to contain a password, token or key. Everyone who can read the staging \
             folder can read the script while it runs. Let the script read the secret from a file \
             on the NAS, or use --force",
            lines.join(", ")
        )));
    }
    ctx.confirm(&format!(
        "Run {} ({} lines) as root on the NAS?",
        safe(&args.file.display().to_string()),
        script.lines().count()
    ))?;
    let job = RootJob {
        label: "exec".into(),
        script,
        timeout_secs: args.timeout,
    };
    let o = ctx.root.run(ctx.dsm.as_ref(), &ctx.config, &job)?;
    let data = json!({"exit": o.exit, "output": o.output});
    Ok(Outcome::new(data, safe_lines(&o.output)).with_exit(u8::try_from(o.exit).unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::RootOutput;
    use crate::testing::{FakeDsm, FakeRoot};

    fn args(script: &str, force: bool) -> (tempfile::TempDir, Args) {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("s.sh");
        std::fs::write(&file, script).unwrap();
        let args = Args {
            file,
            timeout: 9,
            force,
        };
        (folder, args)
    }

    #[test]
    fn nothing_runs_without_confirmation() {
        let dsm = FakeDsm::new();
        let (_folder, args) = args("id", false);
        assert_eq!(run(&dsm.ctx(), &args).unwrap_err().exit_code(), 3);
        assert!(dsm.calls().is_empty());
    }

    #[test]
    fn a_script_with_a_password_needs_force() {
        let mut ctx = FakeDsm::new().ctx();
        ctx.yes = true;
        ctx.root = Box::new(FakeRoot::new(|job| {
            assert_eq!((job.label.as_str(), job.timeout_secs), ("exec", 9));
            Ok(RootOutput {
                exit: 42,
                output: "a\u{1b}[2J\nb".into(),
            })
        }));
        let script = "id\nPASSWORD=hunter2\n";
        let (_folder, refused) = args(script, false);
        let e = run(&ctx, &refused).unwrap_err();
        assert!(e.to_string().contains("line 2"), "{e}");
        assert!(!e.to_string().contains("hunter2"));
        let (_folder, forced) = args(script, true);
        let o = run(&ctx, &forced).unwrap();
        assert_eq!(o.exit, 42);
        assert_eq!(o.text, "a\\u{1b}[2J\nb\n");
        assert_eq!(o.data["output"], "a\u{1b}[2J\nb");
    }
}
