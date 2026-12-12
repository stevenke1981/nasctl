//! Synology security advisories and the builds that fix them. Owned by the security package.
use super::version::DsmVersion;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Patched,
    Vulnerable,
    /// Affected, and Synology offers no fix for this branch.
    NoFix,
    NotAffected,
    /// The advisory does not say anything about this version.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    /// For example `SA-26:19`.
    pub advisory: &'static str,
    pub url: &'static str,
    pub state: State,
    /// The release to install, when there is one.
    pub fixed_in: Option<String>,
}

/// One verdict for each DSM advisory that is tracked.
pub fn dsm(_version: &DsmVersion) -> Vec<Verdict> {
    Vec::new()
}

/// Verdicts for an installed package; empty when no tracked advisory names it.
pub fn package(_id: &str, _version: &str, _dsm: &DsmVersion) -> Vec<Verdict> {
    Vec::new()
}

/// The worst state: vulnerable, no fix, unknown, patched, not affected. `Unknown` when empty.
pub fn overall(verdicts: &[Verdict]) -> State {
    const WORST_FIRST: [State; 5] = [
        State::Vulnerable,
        State::NoFix,
        State::Unknown,
        State::Patched,
        State::NotAffected,
    ];
    WORST_FIRST
        .into_iter()
        .find(|s| verdicts.iter().any(|v| v.state == *s))
        .unwrap_or(State::Unknown)
}
