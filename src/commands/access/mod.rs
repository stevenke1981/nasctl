pub mod api;
pub mod config;
pub mod doctor;
pub mod login;
pub mod logout;
pub mod setup;
pub mod trust;
pub mod whoami;

use crate::config::{Auth, Config};
use crate::credentials::vault::{SystemVault, Vault};
use crate::credentials::{Environment, SystemCredentials};
use crate::dsm::http::HttpDsm;
use crate::dsm::state::StateDir;
use crate::error::Result;
use std::sync::Arc;

/// What these commands use besides the NAS; tests bring their own.
pub struct Surroundings {
    pub environment: Environment,
    pub vault: Arc<dyn Vault>,
    pub state: StateDir,
}

impl Surroundings {
    pub fn system() -> Result<Self> {
        Ok(Surroundings {
            environment: Environment::read(),
            vault: Arc::new(SystemVault),
            state: StateDir::new(crate::config::state_dir()?),
        })
    }
    pub fn credentials(&self, auth: &Auth, no_input: bool) -> SystemCredentials {
        SystemCredentials::with(auth, no_input, self.environment.clone(), self.vault.clone())
    }
    pub fn dsm(&self, config: &Config, no_input: bool) -> HttpDsm {
        let credentials = Box::new(self.credentials(&config.auth, no_input));
        HttpDsm::with(config, credentials, Some(self.state.clone()))
    }
}
