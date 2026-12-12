//! Where the account, the password and the 2-step code come from.

mod command;
pub mod vault;

use crate::config::{Auth, Source};
use crate::error::{Error, Result};
use crate::secret::Secret;
use std::io::Write;
use std::sync::Arc;
use vault::{SystemVault, Vault};

#[derive(Debug, Clone)]
pub struct Found {
    pub value: Secret,
    /// `command`, `keyring`, `environment` or `prompt`.
    pub source: &'static str,
}

/// What a sign-in needs. Each method may start a program or ask the user.
pub trait Provider: Send + Sync {
    /// The account, as far as it is known without asking.
    fn known_account(&self) -> Option<String>;
    fn account(&self) -> Result<String>;
    fn password(&self, account: &str) -> Result<Found>;
    fn otp(&self) -> Result<Secret>;
}

/// `NASCTL_USERNAME` and `NASCTL_PASSWORD`.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    pub username: Option<String>,
    pub password: Option<Secret>,
}

impl Environment {
    pub fn read() -> Self {
        let get = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        Environment {
            username: get("NASCTL_USERNAME"),
            password: get("NASCTL_PASSWORD").map(Secret::new),
        }
    }
}

pub struct SystemCredentials {
    auth: Auth,
    no_input: bool,
    environment: Environment,
    vault: Arc<dyn Vault>,
}

impl SystemCredentials {
    pub fn new(auth: &Auth, no_input: bool) -> Self {
        Self::with(auth, no_input, Environment::read(), Arc::new(SystemVault))
    }
    pub fn with(
        auth: &Auth,
        no_input: bool,
        environment: Environment,
        vault: Arc<dyn Vault>,
    ) -> Self {
        SystemCredentials {
            auth: auth.clone(),
            no_input,
            environment,
            vault,
        }
    }

    /// Whether a password can be had without asking the user; runs no command.
    pub fn has_password(&self, account: Option<&str>) -> Result<bool> {
        let service = &self.auth.keyring_service;
        let stored = || match account {
            Some(a) => Ok(self.vault.get(service, a)?.is_some()),
            None => Ok(false),
        };
        match self.auth.source {
            Source::Command => Ok(!self.auth.password_command.is_empty()),
            Source::Keyring => stored(),
            Source::Env => Ok(self.environment.password.is_some()),
            Source::Prompt => Ok(false),
            Source::Auto => Ok(!self.auth.password_command.is_empty()
                || self.environment.password.is_some()
                || stored().unwrap_or(false)),
        }
    }

    fn by_command(&self) -> Result<Found> {
        let command = &self.auth.password_command;
        let value = command::first_line(command, "auth.password_command", !self.no_input)?;
        Ok(Found {
            value,
            source: "command",
        })
    }
    fn by_vault(&self, account: &str) -> Result<Option<Found>> {
        let found = self.vault.get(&self.auth.keyring_service, account)?;
        Ok(found.map(|value| Found {
            value,
            source: "keyring",
        }))
    }
    fn by_environment(&self) -> Option<Found> {
        let value = self.environment.password.clone()?;
        Some(Found {
            value,
            source: "environment",
        })
    }
    fn by_prompt(&self, account: &str) -> Result<Found> {
        if self.no_input {
            return Err(need_password(
                "no password: set auth.password_command, store it with `nasctl login --save`, \
                 set NASCTL_PASSWORD or run in a terminal",
            ));
        }
        Ok(Found {
            value: prompt_password(account)?,
            source: "prompt",
        })
    }
}

/// Other credentials with a password that is already at hand.
pub struct WithPassword {
    pub password: Found,
    pub rest: SystemCredentials,
}

impl Provider for WithPassword {
    fn known_account(&self) -> Option<String> {
        self.rest.known_account()
    }
    fn account(&self) -> Result<String> {
        self.rest.account()
    }
    fn password(&self, _: &str) -> Result<Found> {
        Ok(self.password.clone())
    }
    fn otp(&self) -> Result<Secret> {
        self.rest.otp()
    }
}

fn need_password(message: &str) -> Error {
    Error::need(message, &["password"])
}

pub fn prompt_password(account: &str) -> Result<Secret> {
    ask_secret(
        &format!("DSM password for {}: ", crate::outcome::safe(account)),
        "password",
    )
}

fn ask_secret(question: &str, what: &str) -> Result<Secret> {
    let answer = rpassword::prompt_password(question)
        .map_err(|e| Error::need(format!("cannot ask for the {what}: {e}"), &[what]))?;
    if answer.is_empty() {
        return Err(Error::need(format!("no {what} was entered"), &[what]));
    }
    Ok(Secret::new(answer))
}

/// Asks on stderr for something that is not secret.
pub fn prompt_line(question: &str, what: &str) -> Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let answer = answer.trim();
    if answer.is_empty() {
        return Err(Error::need(format!("no {what} was entered"), &[what]));
    }
    Ok(answer.to_string())
}

impl Provider for SystemCredentials {
    fn known_account(&self) -> Option<String> {
        let configured = Some(self.auth.username.trim().to_string());
        self.environment
            .username
            .clone()
            .or(configured)
            .filter(|a| !a.is_empty())
    }
    fn account(&self) -> Result<String> {
        match self.known_account() {
            Some(account) => Ok(account),
            None if self.no_input => Err(Error::need(
                "no account: set auth.username or NASCTL_USERNAME",
                &["username"],
            )),
            None => prompt_line("DSM account: ", "username"),
        }
    }
    fn password(&self, account: &str) -> Result<Found> {
        match self.auth.source {
            Source::Command => self.by_command(),
            Source::Keyring => self.by_vault(account)?.ok_or_else(|| {
                need_password(
                    "the credential store has no password for this account: run \
                     `nasctl login --save`",
                )
            }),
            Source::Env => self
                .by_environment()
                .ok_or_else(|| need_password("NASCTL_PASSWORD is not set")),
            Source::Prompt => self.by_prompt(account),
            // A command that is set up and fails is an error: the next source could hold an
            // outdated password, and a wrong one counts towards DSM's auto block.
            Source::Auto if !self.auth.password_command.is_empty() => self.by_command(),
            Source::Auto => {
                // Without a credential store (a server without a desktop) the next one is used.
                if let Ok(Some(found)) = self.by_vault(account) {
                    return Ok(found);
                }
                match self.by_environment() {
                    Some(found) => Ok(found),
                    None => self.by_prompt(account),
                }
            }
        }
    }
    fn otp(&self) -> Result<Secret> {
        if !self.auth.otp_command.is_empty() {
            let command = &self.auth.otp_command;
            return command::first_line(command, "auth.otp_command", !self.no_input);
        }
        if self.no_input {
            return Err(Error::need(
                "this account needs a 2-step code: set auth.otp_command, or run \
                 `nasctl login --trust-device` once in a terminal",
                &["otp"],
            ));
        }
        ask_secret("2-step code: ", "otp")
    }
}

#[cfg(test)]
mod tests;
