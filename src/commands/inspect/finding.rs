//! What the audit-style commands report: findings with a level, worst first.
//!
//! The levels are ordered from the worst to the best, so that `min` is the overall result.
//! `Unreadable` ranks above `Warning`: a part that could not be read is never shown as good.
use crate::error::Error;
use crate::outcome::table;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Something is broken or about to be.
    Failure,
    /// Could not be read, so nothing is known about it.
    Unreadable,
    Warning,
    /// Information that needs no action.
    Note,
    Ok,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Failure => "PROBLEM",
            Level::Unreadable => "UNKNOWN",
            Level::Warning => "WARNING",
            Level::Note => "note",
            Level::Ok => "ok",
        }
    }
    pub fn needs_attention(self) -> bool {
        self <= Level::Warning
    }
    pub fn exit(self) -> u8 {
        u8::from(self.needs_attention())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub level: Level,
    pub area: String,
    pub subject: String,
    pub detail: String,
}

impl Finding {
    pub fn new(
        level: Level,
        area: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Finding {
            level,
            area: area.to_string(),
            subject: subject.into(),
            detail: detail.into(),
        }
    }
}

/// The worst level. Nothing checked is not good news: it is `Unreadable`.
pub fn worst(findings: &[Finding]) -> Level {
    findings
        .iter()
        .map(|f| f.level)
        .min()
        .unwrap_or(Level::Unreadable)
}

/// A part that could not be read, with DSM's reason.
pub fn unreadable(area: &str, subject: impl Into<String>, e: &Error) -> Finding {
    Finding::new(
        Level::Unreadable,
        area,
        subject,
        format!("could not be read: {e}"),
    )
}

/// One line for the top of a report.
pub fn verdict(level: Level) -> &'static str {
    match level {
        Level::Failure => "PROBLEM: something is failing and needs action.",
        Level::Unreadable => {
            "UNKNOWN: part of this could not be read. Do not take the rest as a clean bill of health."
        }
        Level::Warning => "ATTENTION: something needs a look.",
        Level::Note | Level::Ok => {
            "No problem is reported in the parts that could be read. This is DSM's own report at this moment; it does not replace backups."
        }
    }
}

/// A table with the worst findings first; findings of one level keep their order.
pub fn render(findings: &[Finding]) -> String {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| f.level);
    let mut rows = vec![vec![
        "LEVEL".to_string(),
        "AREA".into(),
        "WHAT".into(),
        "DETAIL".into(),
    ]];
    rows.extend(sorted.iter().map(|f| {
        vec![
            f.level.label().to_string(),
            f.area.clone(),
            f.subject.clone(),
            f.detail.clone(),
        ]
    }));
    table(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_part_outranks_a_warning_and_nothing_is_not_ok() {
        let f = |l| Finding::new(l, "a", "b", "c");
        assert_eq!(
            worst(&[f(Level::Ok), f(Level::Unreadable), f(Level::Warning)]),
            Level::Unreadable
        );
        assert_eq!(worst(&[]), Level::Unreadable);
        assert!(!Level::Note.needs_attention());
        assert_eq!(Level::Warning.exit(), 1);
        let text = render(&[f(Level::Ok), f(Level::Failure)]);
        assert!(
            text.lines().nth(1).unwrap().starts_with("PROBLEM"),
            "{text}"
        );
    }
}
