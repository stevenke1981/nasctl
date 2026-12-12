//! The human text of an alert run.
use super::finding::{Finding, Kind, Level};
use crate::outcome::{safe, table};
use serde_json::Value;

pub struct View<'a> {
    pub nas: &'a str,
    pub findings: &'a [Finding],
    pub first_run: bool,
    pub push: &'a Value,
    pub state: &'a Value,
    pub aborted: bool,
}

fn level(l: Level) -> &'static str {
    match l {
        Level::Critical => "CRITICAL",
        Level::Warning => "WARNING",
        Level::Info => "INFO",
    }
}

pub fn text(v: &View) -> String {
    let attention = v.findings.iter().filter(|f| f.needs_attention()).count();
    let mut out = if v.findings.is_empty() {
        format!(
            "{}: all checks ran and found nothing to report.\n",
            safe(v.nas)
        )
    } else {
        let mut rows = vec![
            ["LEVEL", "KIND", "CODE", "SUBJECT", "MESSAGE"]
                .map(String::from)
                .to_vec(),
        ];
        for f in v.findings {
            rows.push(vec![
                level(f.level).into(),
                if f.kind == Kind::Event {
                    "event"
                } else {
                    "condition"
                }
                .into(),
                f.code.clone(),
                f.subject.clone(),
                f.message.clone(),
            ]);
        }
        format!(
            "{}: {attention} finding(s) need attention.\n\n{}",
            safe(v.nas),
            table(&rows)
        )
    };
    if v.aborted {
        out.push_str(
            "\nThe NAS could not be checked at all; the findings above are all there is.\n",
        );
    }
    if v.first_run {
        out.push_str(
            "\nFirst run: the baseline was written. Events are reported from the next run on.\n",
        );
    }
    if v.push["requested"] == true {
        let status = v.push["status"].as_str().unwrap_or("?");
        out.push_str(&format!("\nWebhook: {status}"));
        if let Some(e) = v.push["error"].as_str() {
            out.push_str(&format!(" ({})", safe(e)));
        }
        out.push('\n');
    }
    match v.state["written"].as_bool() {
        Some(true) => {}
        _ => match v.state["error"].as_str() {
            Some(e) => out.push_str(&format!(
                "\nThe baseline could not be written: {}\n",
                safe(e)
            )),
            None => out.push_str("\nThe baseline was not changed (--no-update).\n"),
        },
    }
    out
}
