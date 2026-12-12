//! Running a script once as root on the NAS. Owned by the manage work package.
use crate::config::Config;
use crate::dsm::Dsm;
use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootJob {
    /// Short name shown in Task Scheduler while the job runs, e.g. `audit`.
    pub label: String,
    /// `/bin/sh` script. DSM administrators can read it while it runs: never put a secret in it.
    pub script: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOutput {
    /// The script's own exit status; 124 when it was stopped at the timeout.
    pub exit: i32,
    /// stdout and stderr.
    pub output: String,
}

/// Abstracted so that commands can be tested without a NAS.
pub trait RootRunner: Send + Sync {
    fn run(&self, dsm: &dyn Dsm, config: &Config, job: &RootJob) -> Result<RootOutput>;
}

/// Uses a temporary Task Scheduler task and a staging folder (`deploy.stage_dir`).
pub struct TaskRunner;

impl RootRunner for TaskRunner {
    fn run(&self, _: &dyn Dsm, _: &Config, _: &RootJob) -> Result<RootOutput> {
        Err(Error::failed("not implemented yet"))
    }
}
