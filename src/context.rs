use crate::config::Config;
use crate::dsm::{Dsm, ReadOnly, http::HttpDsm};
use crate::error::{Error, Result};
use crate::root::{RootRunner, TaskRunner};
use std::io::{IsTerminal, Write};

/// What every command gets.
pub struct Ctx {
    pub config: Config,
    /// Answer every confirmation with yes.
    pub yes: bool,
    /// Never ask; a missing answer is exit status 3.
    pub no_input: bool,
    pub dsm: Box<dyn Dsm>,
    pub root: Box<dyn RootRunner>,
}

impl Ctx {
    /// Nothing is sent before the first call.
    pub fn new(config: Config, yes: bool, no_input: bool) -> Result<Self> {
        let no_input = no_input || !std::io::stdin().is_terminal();
        Ok(Ctx {
            dsm: Box::new(HttpDsm::new(&config, no_input)?),
            root: Box::new(TaskRunner),
            config,
            yes,
            no_input,
        })
    }
    /// The same connection, refusing every write.
    pub fn read_only(mut self) -> Self {
        self.dsm = Box::new(ReadOnly(self.dsm));
        self
    }
    /// Asks before something is changed. `what` is a question such as `Delete /docs/a.txt?`.
    pub fn confirm(&self, what: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if self.no_input {
            return Err(Error::need(
                format!("{what} Not confirmed: add --yes."),
                &["confirmation"],
            ));
        }
        eprint!("{what} [y/N] ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            Ok(())
        } else {
            Err(Error::Declined)
        }
    }
}
