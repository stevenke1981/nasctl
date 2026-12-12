//! What goes to the webhook, and what the state remembers about it.
//!
//! The webhook is told about new conditions, reminders after 24 hours, events, resolved
//! conditions and, once a day, that the check still runs. Nothing is marked as told until the
//! POST was answered with a success.
use super::clock::rfc3339;
use super::finding::{Finding, Kind, Level};
use super::state::{MAX_PENDING, PendingEvent, State, Tracked};
use crate::outcome::safe;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const DAY: i64 = 86_400;

#[derive(Debug, Default)]
pub struct Plan {
    pub new: Vec<Finding>,
    pub reminders: Vec<Finding>,
    pub events: Vec<PendingEvent>,
    pub resolved: Vec<Tracked>,
    pub heartbeat: bool,
    /// Conditions that need attention now, for the summary.
    pub open: usize,
}

impl Plan {
    /// Whether there is anything to say; a heartbeat alone is something.
    pub fn is_empty(&self) -> bool {
        self.new.is_empty()
            && self.reminders.is_empty()
            && self.events.is_empty()
            && self.resolved.is_empty()
            && !self.heartbeat
    }
}

/// `unread(group)`: that check could not be read in this run.
pub fn plan(
    state: &State,
    current: &[Finding],
    events_now: &[Finding],
    unread: &dyn Fn(&str) -> bool,
    now: i64,
) -> Plan {
    let conditions: Vec<&Finding> = current
        .iter()
        .filter(|f| f.kind == Kind::Condition)
        .collect();
    let present: BTreeSet<String> = conditions.iter().map(|f| f.key()).collect();
    let mut plan = Plan::default();
    for f in conditions.iter().filter(|f| f.needs_attention()) {
        plan.open += 1;
        match state.conditions.get(&f.key()) {
            Some(t) if t.notified_at.is_some() && f.level >= t.level => {
                if t.notified_at.is_some_and(|at| now - at >= DAY) {
                    plan.reminders.push((*f).clone());
                }
            }
            _ => plan.new.push((*f).clone()),
        }
    }
    plan.resolved = state
        .conditions
        .iter()
        .filter(|(k, t)| t.notified_at.is_some() && !present.contains(*k) && !unread(&t.group))
        .map(|(_, t)| t.clone())
        .collect();
    plan.events = state
        .pending_events
        .iter()
        .cloned()
        .chain(events_now.iter().map(|f| PendingEvent {
            finding: f.clone(),
            detected_at: now,
        }))
        .collect();
    plan.heartbeat = state.last_heartbeat.is_none_or(|at| now - at >= DAY);
    plan
}

fn cap_pending(state: &mut State) {
    if state.pending_events.len() > MAX_PENDING {
        let extra = state.pending_events.len() - MAX_PENDING;
        state.pending_events.drain(..extra);
        state.dropped_events += extra as u64;
    }
}

/// Keeps events for the next `--push` run. A run that does not push (a manual look) would
/// otherwise use them up: the baseline moves on and the webhook never hears of them.
pub fn queue_events(state: &mut State, events: &[Finding], now: i64) {
    state
        .pending_events
        .extend(
            events
                .iter()
                .filter(|f| f.kind == Kind::Event)
                .map(|f| PendingEvent {
                    finding: f.clone(),
                    detected_at: now,
                }),
        );
    cap_pending(state);
}

/// Brings `state` up to date after the POST: `delivered` is false when it failed, and then
/// everything that was not told stays to be told next time.
pub fn apply(
    state: &mut State,
    current: &[Finding],
    plan: &Plan,
    unread: &dyn Fn(&str) -> bool,
    delivered: bool,
    now: i64,
) {
    let mut present = BTreeSet::new();
    for f in current.iter().filter(|f| f.kind == Kind::Condition) {
        present.insert(f.key());
        let t = state.conditions.entry(f.key()).or_insert_with(|| Tracked {
            code: f.code.clone(),
            subject: f.subject.clone(),
            group: f.group.clone(),
            level: f.level,
            message: String::new(),
            first_seen: now,
            notified_at: None,
        });
        if f.level < t.level {
            // Got worse: say so again.
            t.notified_at = None;
        }
        t.level = f.level;
        t.message = f.message.clone();
        t.group = f.group.clone();
    }
    if delivered {
        for f in plan.new.iter().chain(&plan.reminders) {
            if let Some(t) = state.conditions.get_mut(&f.key()) {
                t.notified_at = Some(now);
            }
        }
        for t in &plan.resolved {
            state
                .conditions
                .remove(&format!("{}|{}", t.code, t.subject));
        }
        state.pending_events.clear();
        state.dropped_events = 0;
        if plan.heartbeat {
            state.last_heartbeat = Some(now);
        }
    } else {
        state.pending_events = plan.events.clone();
        cap_pending(state);
    }
    // A condition that was never announced needs no "resolved".
    state
        .conditions
        .retain(|k, t| present.contains(k) || t.notified_at.is_some() || unread(&t.group));
}

fn line(f: &Finding) -> String {
    format!(
        "[{}] {}: {}",
        level_name(f.level),
        safe(&f.subject),
        safe(&f.message)
    )
}

fn level_name(l: Level) -> &'static str {
    match l {
        Level::Critical => "critical",
        Level::Warning => "warning",
        Level::Info => "info",
    }
}

fn finding_json(f: &Finding) -> Value {
    json!({"level": f.level, "code": f.code, "subject": f.subject, "kind": f.kind, "message": f.message})
}

/// The body of the POST. Documented in `docs/alerts.md`; change both together.
pub fn body(nas: &str, plan: &Plan, dropped: u64, now: i64) -> Value {
    let mut text = Vec::new();
    let mut section = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            text.push(format!("{title}:"));
            text.extend(lines.into_iter().map(|l| format!("  {l}")));
        }
    };
    section("New", plan.new.iter().map(line).collect());
    section("Still open", plan.reminders.iter().map(line).collect());
    section(
        "Events",
        plan.events.iter().map(|e| line(&e.finding)).collect(),
    );
    section(
        "Resolved",
        plan.resolved
            .iter()
            .map(|t| format!("{}: {}", safe(&t.subject), safe(&t.code)))
            .collect(),
    );
    if dropped > 0 {
        text.push(format!(
            "{dropped} older event(s) were dropped while the webhook was unreachable."
        ));
    }
    let summary = format!(
        "{nas}: {} new, {} resolved, {} event(s), {} open",
        plan.new.len(),
        plan.resolved.len(),
        plan.events.len(),
        plan.open
    );
    let mut all = vec![summary.clone()];
    all.extend(text);
    if plan.heartbeat && plan.new.is_empty() && plan.events.is_empty() && plan.resolved.is_empty() {
        all.push("The check is running.".into());
    }
    json!({
        "schema": "nasctl.alert/1",
        "nas": nas,
        "sent_at": rfc3339(now),
        "summary": summary,
        "text": all.join("\n"),
        "heartbeat": plan.heartbeat,
        "open": plan.open,
        "new": plan.new.iter().map(finding_json).collect::<Vec<_>>(),
        "reminders": plan.reminders.iter().map(finding_json).collect::<Vec<_>>(),
        "events": plan.events.iter().map(|e| {
            let mut v = finding_json(&e.finding);
            v["detected_at"] = json!(rfc3339(e.detected_at));
            v
        }).collect::<Vec<_>>(),
        "resolved": plan.resolved.iter().map(|t| json!({
            "level": t.level, "code": t.code, "subject": t.subject, "message": t.message,
            "since": rfc3339(t.first_seen),
        })).collect::<Vec<_>>(),
        "dropped_events": dropped,
    })
}
