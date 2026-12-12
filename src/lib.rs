//! Audit, harden and operate a Synology NAS over the DSM Web API.
//!
//! Commands are plain functions from a [`context::Ctx`] and their arguments to an
//! [`outcome::Outcome`]; only `cli` prints and only `dsm::http` talks to the network.

pub mod cli;
pub mod commands;
pub mod config;
pub mod context;
pub mod credentials;
pub mod dsm;
pub mod error;
pub mod files;
pub mod model;
pub mod outcome;
pub mod root;
pub mod secret;
#[cfg(test)]
pub mod testing;
