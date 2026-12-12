use super::{Surroundings, config::write};
use crate::config::{Config, Source, parse_network};
use crate::context::Ctx;
use crate::credentials::{Found, Provider, WithPassword, prompt_line, prompt_password};
use crate::dsm::http::HttpDsm;
use crate::dsm::origin::Origin;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use crate::secret::Secret;
use serde_json::json;
use toml::{Table, Value};

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// DSM address such as https://192.0.2.10:5001; several are tried in order
    #[arg(long, value_name = "URL", num_args = 1..)]
    pub origin: Vec<String>,
    /// DSM administrator account
    #[arg(long, value_name = "NAME")]
    pub username: Option<String>,
    /// Program and arguments that print the password; must be the last option
    #[arg(
        long,
        value_name = "COMMAND",
        num_args = 1..,
        allow_hyphen_values = true,
        conflicts_with_all = ["keyring", "env"]
    )]
    pub password_command: Vec<String>,
    /// Store the password in the system's credential store
    #[arg(long, conflicts_with = "env")]
    pub keyring: bool,
    /// Take the password from NASCTL_PASSWORD each time
    #[arg(long)]
    pub env: bool,
    /// Network sign-ins are expected from, e.g. 192.0.2.0/24
    #[arg(long, value_name = "CIDR", num_args = 1..)]
    pub allow_network: Vec<String>,
    /// File Station folder for temporary uploads, e.g. /docker/.nasctl
    #[arg(long, value_name = "PATH")]
    pub stage_dir: Option<String>,
    /// Have DSM trust this computer, so that later sign-ins need no 2-step code
    #[arg(long)]
    pub trust_device: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Surroundings::system()?)
}

pub fn run_with(ctx: &Ctx, args: &Args, around: &Surroundings) -> Result<Outcome> {
    let mut config = ctx.config.clone();
    if !args.password_command.is_empty() {
        config.auth.source = Source::Command;
        config.auth.password_command = args.password_command.clone();
    } else if args.keyring {
        config.auth.source = Source::Keyring;
    } else if args.env {
        config.auth.source = Source::Env;
    }
    if !args.origin.is_empty() {
        config.nas.origins = args.origin.clone();
    }
    if let Some(name) = &args.username {
        config.auth.username = name.trim().to_string();
    }
    if !args.allow_network.is_empty() {
        config.nas.allowed_networks = args.allow_network.clone();
    }
    if let Some(folder) = &args.stage_dir {
        config.deploy.stage_dir = stage_dir(folder)?;
    }
    config.session.trust_device |= args.trust_device;
    for network in &config.nas.allowed_networks {
        parse_network(network)?;
    }
    if config.auth.username.is_empty() {
        config.auth.username = around.environment.username.clone().unwrap_or_default();
    }

    if ctx.no_input {
        report_missing(&config, args, around)?;
    }
    if config.nas.origins.is_empty() {
        let question = "DSM address, e.g. https://192.0.2.10:5001: ";
        config.nas.origins = vec![prompt_line(question, "origin")?];
    }
    for origin in &mut config.nas.origins {
        *origin = Origin::parse(origin)?.to_string();
    }
    if config.auth.username.is_empty() {
        config.auth.username = prompt_line("DSM account: ", "username")?;
    }

    // The account given here counts, not NASCTL_USERNAME.
    let around = Surroundings {
        environment: crate::credentials::Environment {
            username: None,
            password: around.environment.password.clone(),
        },
        vault: around.vault.clone(),
        state: around.state.clone(),
    };
    let account = config.auth.username.clone();
    let credentials = around.credentials(&config.auth, ctx.no_input);
    let provider: Box<dyn Provider> = if args.keyring {
        Box::new(WithPassword {
            password: new_password(ctx, &around, &config, &account)?,
            rest: credentials,
        })
    } else {
        Box::new(credentials)
    };
    let dsm = HttpDsm::with(&config, provider, Some(around.state.clone()));
    let (info, password) = dsm.sign_in(false)?;
    drop(dsm);

    if args.keyring {
        let service = &config.auth.keyring_service;
        around.vault.set(service, &account, &password)?;
    }
    let backup = save(&config, args)?;

    let file = config.file.display().to_string();
    let mut text = format!(
        "Signed in to {} as {}.\nWrote {}.\n",
        info.origin,
        safe(&info.account),
        safe(&file)
    );
    if let Some(b) = &backup {
        text += &format!(
            "The previous file, with its comments, is now {}.\n",
            safe(b)
        );
    }
    if config.nas.origins.len() > 1 {
        text += "Only this address was used; the certificates of the others are stored when they \
                 are used for the first time.\n";
    }
    text += "Next: `nasctl doctor`.\n";
    let data = json!({
        "file": file,
        "backup": backup,
        "origin": info.origin,
        "account": info.account,
        "credential_source": info.credential_source,
    });
    Ok(Outcome::new(data, text))
}

/// All missing values at once, so that a script does not find them one by one.
fn report_missing(config: &Config, args: &Args, around: &Surroundings) -> Result<()> {
    let account = Some(config.auth.username.as_str()).filter(|a| !a.is_empty());
    let mut missing = Vec::new();
    let mut hints = Vec::new();
    if config.nas.origins.is_empty() {
        missing.push("origin");
        hints.push("--origin URL");
    }
    if account.is_none() {
        missing.push("username");
        hints.push("--username NAME");
    }
    let credentials = around.credentials(&config.auth, true);
    let given = args.keyring && around.environment.password.is_some();
    if !given && !credentials.has_password(account)? {
        missing.push("password");
        hints.push(if args.env || args.keyring {
            "NASCTL_PASSWORD in the environment"
        } else {
            "--password-command COMMAND..., or NASCTL_PASSWORD with --env or --keyring"
        });
    }
    if missing.is_empty() {
        return Ok(());
    }
    let message = format!("setup still needs: {}", hints.join("; "));
    Err(Error::need(message, &missing))
}

/// The password to store: from the environment, the terminal, or the one already stored.
fn new_password(ctx: &Ctx, around: &Surroundings, config: &Config, account: &str) -> Result<Found> {
    let found = |value: Secret, source| Found { value, source };
    if let Some(p) = &around.environment.password {
        return Ok(found(p.clone(), "environment"));
    }
    if !ctx.no_input {
        return Ok(found(prompt_password(account)?, "prompt"));
    }
    around.credentials(&config.auth, true).password(account)
}

fn stage_dir(folder: &str) -> Result<String> {
    let path = folder.trim().trim_end_matches('/');
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let usable = path.starts_with('/')
        && parts.iter().all(|p| !matches!(*p, "" | "." | ".."))
        && !path.chars().any(char::is_control);
    if usable {
        Ok(path.to_string())
    } else {
        Err(Error::Usage(
            "--stage-dir must be a File Station path such as /docker/.nasctl".into(),
        ))
    }
}

/// Changes only the keys this command is about; everything else in the file stays.
fn save(config: &Config, args: &Args) -> Result<Option<String>> {
    let text = match std::fs::read_to_string(&config.file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let mut file: Table = toml::from_str(&text)
        .map_err(|_| Error::failed("the configuration file changed and is now invalid"))?;
    let all = Table::try_from(config)
        .map_err(|e| Error::failed(format!("cannot write the configuration: {e}")))?;
    let mut keys = vec![("nas", "origins"), ("auth", "username")];
    if !args.password_command.is_empty() {
        keys.extend([("auth", "source"), ("auth", "password_command")]);
    }
    if args.keyring || args.env {
        keys.push(("auth", "source"));
    }
    if !args.allow_network.is_empty() {
        keys.push(("nas", "allowed_networks"));
    }
    if args.stage_dir.is_some() {
        keys.push(("deploy", "stage_dir"));
    }
    if args.trust_device {
        keys.push(("session", "trust_device"));
    }
    for (section, key) in keys {
        let value = all.get(section).and_then(|s| s.get(key)).cloned();
        let target = file
            .entry(section)
            .or_insert_with(|| Value::Table(Table::new()));
        if let (Some(value), Some(target)) = (value, target.as_table_mut()) {
            target.insert(key.to_string(), value);
        }
    }
    let text = toml::to_string_pretty(&file)
        .map_err(|e| Error::failed(format!("cannot write the configuration: {e}")))?;
    Config::parse(&text)?;
    write(&config.file, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_command_takes_the_rest_of_the_line() {
        use crate::commands::Command;
        use clap::Parser;
        let parse = |line: &str| crate::cli::Cli::try_parse_from(line.split(' '));
        let line = "nasctl setup --origin https://a https://b --username ops \
                    --password-command op read -n --account x";
        match parse(line).unwrap().command {
            Command::Setup(a) => {
                assert_eq!(a.origin, ["https://a", "https://b"]);
                let expected = ["op", "read", "-n", "--account", "x"];
                assert_eq!(a.password_command, expected);
            }
            c => panic!("{c:?}"),
        }
        assert!(parse("nasctl setup --keyring --env").is_err());
    }

    #[test]
    fn stage_folders() {
        assert_eq!(stage_dir("/docker/.nasctl/").unwrap(), "/docker/.nasctl");
        for bad in ["", "/", "docker", "/docker/../etc", "/docker//x", "/a\nb"] {
            assert!(stage_dir(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn saving_keeps_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        let before = "# mine\n[nas]\nname = 'attic'\norigins = ['https://192.0.2.9:5001']\n\
                      [auth]\npassword_command = ['op']\n[incident]\nioc_ips = ['203.0.113.9']\n";
        std::fs::write(&file, before).unwrap();
        let mut config = Config::load(Some(&file)).unwrap();
        config.nas.origins = vec!["https://192.0.2.10:5001".into()];
        config.auth.username = "ops".into();
        config.auth.source = Source::Env;
        let args = Args {
            env: true,
            ..Args::default()
        };
        let backup = save(&config, &args).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), before);
        assert_eq!(Config::load(Some(&file)).unwrap(), config);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("snapshots"),
            "defaults are not written: {text}"
        );
    }
}
