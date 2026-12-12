//! What one pass of `alert` reports.
use serde::{Deserialize, Serialize};
use std::fmt::Display;

/// Declaration order is the sort order: worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// True now, and reported as long as it stays true.
    Condition,
    /// Happened since the last run, reported once.
    Event,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub level: Level,
    pub code: String,
    /// What it is about: a disk, a share, a package. Together with `code` it identifies the
    /// finding from run to run, so it must not contain anything that changes (counts, times).
    pub subject: String,
    pub kind: Kind,
    /// Contains text from the NAS; escape it with `outcome::safe` before a terminal sees it.
    pub message: String,
    /// The check that produced it. Conditions of a check that could not be read are neither
    /// resolved nor forgotten.
    #[serde(skip)]
    pub group: String,
    /// The check could not tell. Never means "fine".
    #[serde(skip)]
    pub unreadable: bool,
}

impl Finding {
    pub fn condition(
        group: &str,
        level: Level,
        code: &str,
        subject: &str,
        message: impl Into<String>,
    ) -> Self {
        Finding {
            level,
            code: code.into(),
            subject: subject.into(),
            kind: Kind::Condition,
            message: message.into(),
            group: group.into(),
            unreadable: false,
        }
    }

    pub fn event(
        group: &str,
        level: Level,
        code: &str,
        subject: &str,
        message: impl Into<String>,
    ) -> Self {
        Finding {
            kind: Kind::Event,
            ..Self::condition(group, level, code, subject, message)
        }
    }

    /// `{base}_unreadable`: something could not be read, so nothing can be said about `what`.
    pub fn unreadable(
        group: &str,
        base: &str,
        subject: &str,
        what: &str,
        why: impl Display,
    ) -> Self {
        Finding {
            unreadable: true,
            ..Self::condition(
                group,
                Level::Warning,
                &format!("{base}_unreadable"),
                subject,
                format!("could not read {what}: {why}"),
            )
        }
    }

    /// Identifies the finding from run to run.
    pub fn key(&self) -> String {
        format!("{}|{}", self.code, self.subject)
    }

    pub fn needs_attention(&self) -> bool {
        self.level != Level::Info
    }
}

pub fn sort(findings: &mut [Finding]) {
    findings.sort_by(|a, b| (a.level, &a.code, &a.subject).cmp(&(b.level, &b.code, &b.subject)));
}
