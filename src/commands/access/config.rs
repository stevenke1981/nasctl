use crate::config::Config;
use crate::context::Ctx;
use crate::dsm::state::{create_private_dir, write_private};
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use serde_json::json;
use std::path::Path;

const TEMPLATE: &str = include_str!("config.template.toml");

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// Write a commented file with every setting
    Init {
        /// Replace an existing file
        #[arg(long)]
        force: bool,
    },
    /// Show the settings in use; of commands only the program name
    Show,
    /// Show where the file is
    Path,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let file = &ctx.config.file;
    let shown = file.display().to_string();
    match args.action {
        Action::Init { force } => {
            if file.exists() && !force {
                return Err(Error::failed(format!(
                    "{shown} exists already; --force replaces it"
                )));
            }
            let backup = write(file, TEMPLATE)?;
            let mut text = format!("Wrote {}.\n", safe(&shown));
            if let Some(b) = &backup {
                text += &format!("The previous file is now {}.\n", safe(b));
            }
            text += "Fill in nas.origins and auth.username, or run `nasctl setup`.\n";
            Ok(Outcome::new(
                json!({ "file": shown, "backup": backup }),
                text,
            ))
        }
        Action::Show => {
            let config = masked(&ctx.config);
            let exists = file.is_file();
            let text = toml::to_string_pretty(&config)
                .map_err(|e| Error::failed(format!("cannot show the configuration: {e}")))?;
            let note = if exists {
                ""
            } else {
                " (missing; these are the defaults)"
            };
            let text = format!("# {}{note}\n{text}", safe(&shown));
            Ok(Outcome::new(
                json!({ "file": shown, "exists": exists, "config": config }),
                text,
            ))
        }
        Action::Path => Ok(Outcome::new(
            json!({ "file": shown, "exists": file.is_file() }),
            format!("{}\n", safe(&shown)),
        )),
    }
}

/// Arguments of commands can be secret, or say where one is.
fn masked(config: &Config) -> Config {
    let mut config = config.clone();
    for command in [
        &mut config.auth.password_command,
        &mut config.auth.otp_command,
    ] {
        if command.len() > 1 {
            command.truncate(1);
            command.push("***".into());
        }
    }
    config
}

/// Replaces the configuration file and returns the name of the copy of the previous one.
pub(super) fn write(file: &Path, text: &str) -> Result<Option<String>> {
    if file.as_os_str().is_empty() {
        return Err(Error::failed("there is no configuration file to write"));
    }
    if let Some(folder) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir(folder)?;
    }
    let mut backup = None;
    if file.exists() {
        let mut name = file.as_os_str().to_owned();
        name.push(".bak");
        let previous = std::fs::read(file)?;
        write_private(Path::new(&name), &previous)?;
        backup = Some(name.to_string_lossy().into_owned());
    }
    write_private(file, text.as_bytes())?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    #[test]
    fn the_template_lists_every_setting_with_its_default() {
        assert_eq!(Config::parse(TEMPLATE).unwrap(), Config::default());
        // `#key = value` is a setting that is commented out, `# text` a comment.
        let all: String = TEMPLATE
            .lines()
            .map(|l| match l.strip_prefix('#') {
                Some(setting) if !setting.starts_with(' ') => format!("{setting}\n"),
                _ => format!("{l}\n"),
            })
            .collect();
        assert_eq!(Config::parse(&all).unwrap(), Config::default());
        let listed: toml::Table = toml::from_str(&all).unwrap();
        let full = toml::Table::try_from(Config::default()).unwrap();
        assert_eq!(listed, full);
    }

    #[test]
    fn init_keeps_an_existing_file_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FakeDsm::new().ctx();
        ctx.config.file = dir.path().join("sub").join("config.toml");
        let file = ctx.config.file.clone();
        let init = |force| {
            run(
                &ctx,
                &Args {
                    action: Action::Init { force },
                },
            )
        };
        init(false).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), TEMPLATE);
        std::fs::write(&file, "# mine").unwrap();
        assert!(init(false).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "# mine");
        let o = init(true).unwrap();
        let backup = o.data["backup"].as_str().unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), "# mine");
    }

    #[test]
    fn show_masks_the_arguments_of_commands() {
        let mut ctx = FakeDsm::new().ctx();
        let command = ["op", "read", "op://Private/NAS/password"];
        ctx.config.auth.password_command = command.map(String::from).to_vec();
        ctx.config.auth.otp_command = vec!["otp".into(), "hunter2".into()];
        let o = run(
            &ctx,
            &Args {
                action: Action::Show,
            },
        )
        .unwrap();
        for text in [o.text, o.data.to_string()] {
            assert!(text.contains("op") && text.contains("***"), "{text}");
            assert!(
                !text.contains("op://") && !text.contains("hunter2"),
                "{text}"
            );
        }
    }
}
