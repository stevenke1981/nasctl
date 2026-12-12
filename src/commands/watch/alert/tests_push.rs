use super::tests::{T0, args, healthy_at, with_nas};
use super::*;
use crate::testing::FakeDsm;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

const DAY: i64 = 86_400;

#[derive(Default)]
pub(super) struct Recorder {
    pub(super) sent: Mutex<Vec<Value>>,
    pub(super) down: AtomicBool,
}

impl Sender for Recorder {
    fn send(&self, body: &Value) -> Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::failed("the webhook at hooks.example did not answer"));
        }
        self.sent.lock().unwrap().push(body.clone());
        Ok(())
    }
}

impl Recorder {
    fn messages(&self) -> Vec<Value> {
        self.sent.lock().unwrap().clone()
    }
    pub(super) fn last(&self) -> Value {
        self.messages().last().cloned().expect("a message was sent")
    }
}

/// One run at `now` against a healthy NAS that `tweak` changes.
pub(super) fn push_at(
    dir: &Path,
    now: i64,
    hook: &Recorder,
    tweak: impl FnOnce(FakeDsm) -> FakeDsm,
) -> Outcome {
    let dsm = tweak(healthy_at(now));
    let mut ctx = dsm.ctx();
    ctx.config.nas.origins = vec!["https://192.0.2.10:5001".into()];
    ctx.config.nas.name = "home".into();
    let env = Env {
        state_dir: dir.to_path_buf(),
        now,
        sender: Some(hook),
    };
    let a = Args {
        push: true,
        ..args()
    };
    let o = run_with(&ctx, &a, &env).unwrap();
    assert!(dsm.writes().is_empty());
    o
}

fn firewall_off(d: FakeDsm) -> FakeDsm {
    d.on(
        "SYNO.Core.Security.Firewall",
        "get",
        json!({"enable_firewall": false}),
    )
}

fn same(d: FakeDsm) -> FakeDsm {
    d
}

fn codes_of(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_condition_is_told_once_then_as_a_reminder_after_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    let o = push_at(dir.path(), T0, &hook, firewall_off);
    assert_eq!(o.data["push"]["status"], "sent");
    let m = hook.last();
    assert_eq!(m["schema"], "nasctl.alert/1");
    assert_eq!(m["nas"], "home");
    assert_eq!(m["heartbeat"], true);
    assert!(codes_of(&m["new"]).contains(&"firewall_off".to_string()));
    assert_eq!(m["reminders"], json!([]));
    assert!(m["text"].as_str().unwrap().contains("firewall"));
    assert!(m["sent_at"].as_str().unwrap().ends_with('Z'));

    let o = push_at(dir.path(), T0 + 600, &hook, firewall_off);
    assert_eq!(o.data["push"]["status"], "nothing_to_send");
    assert_eq!(hook.messages().len(), 1);
    assert_eq!(
        o.exit, 1,
        "the exit status follows the condition, not the webhook"
    );

    push_at(dir.path(), T0 + DAY - 60, &hook, firewall_off);
    assert_eq!(hook.messages().len(), 1);
    push_at(dir.path(), T0 + DAY + 60, &hook, firewall_off);
    let m = hook.last();
    assert_eq!(hook.messages().len(), 2);
    assert!(codes_of(&m["reminders"]).contains(&"firewall_off".to_string()));
    assert_eq!(
        m["new"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == "firewall_off")
            .count(),
        0
    );
    assert_eq!(m["heartbeat"], true, "a day has passed since the first one");
}

#[test]
fn a_resolved_condition_is_told_and_then_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    push_at(dir.path(), T0, &hook, firewall_off);
    let o = push_at(dir.path(), T0 + 600, &hook, same);
    assert_eq!(o.data["push"]["status"], "sent");
    let m = hook.last();
    assert_eq!(codes_of(&m["resolved"]), ["firewall_off"]);
    assert_eq!(m["resolved"][0]["subject"], "firewall");
    assert!(
        m["resolved"][0]["since"]
            .as_str()
            .unwrap()
            .starts_with("2027-01-1")
    );
    let o = push_at(dir.path(), T0 + 1200, &hook, same);
    assert_eq!(o.data["push"]["status"], "nothing_to_send");
    // Back again: new again.
    push_at(dir.path(), T0 + 1800, &hook, firewall_off);
    assert!(codes_of(&hook.last()["new"]).contains(&"firewall_off".to_string()));
}

#[test]
fn a_failed_post_keeps_everything_for_the_next_run() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    // Baseline, then a restart and a new condition while the webhook is down.
    push_at(dir.path(), T0, &hook, same);
    hook.down.store(true, Ordering::SeqCst);
    let o = push_at(dir.path(), T0 + 600, &hook, |d| {
        firewall_off(d).on("SYNO.Core.System", "info", json!({
            "firmware_ver": "DSM 7.2.1-69057 Update 14", "up_time": "0:05:00", "time": "2026-12-13 10:00:00"}))
    });
    assert_eq!(o.data["push"]["status"], "failed");
    assert!(
        o.data["push"]["error"]
            .as_str()
            .unwrap()
            .contains("did not answer")
    );
    assert_eq!(o.exit, 1);
    assert!(o.text.contains("Webhook: failed"));
    assert_eq!(
        hook.messages().len(),
        1,
        "only the baseline run was delivered"
    );
    // Still down; the baseline moved on, so the restart is not detected a second time.
    let o = push_at(dir.path(), T0 + 1200, &hook, firewall_off);
    assert_eq!(o.data["push"]["status"], "failed");
    assert!(!codes_of(&o.data["findings"]).contains(&"nas_restarted".to_string()));
    // Up again: everything arrives, the event once.
    hook.down.store(false, Ordering::SeqCst);
    let o = push_at(dir.path(), T0 + 1800, &hook, firewall_off);
    assert_eq!(o.data["push"]["status"], "sent");
    let m = hook.last();
    assert_eq!(codes_of(&m["events"]), ["nas_restarted"]);
    assert!(m["events"][0]["detected_at"].is_string());
    assert!(codes_of(&m["new"]).contains(&"firewall_off".to_string()));
    let o = push_at(dir.path(), T0 + 2400, &hook, firewall_off);
    assert_eq!(o.data["push"]["status"], "nothing_to_send");
}

#[test]
fn a_check_that_cannot_be_read_does_not_resolve_its_conditions() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    push_at(dir.path(), T0, &hook, firewall_off);
    // The firewall cannot be read now: that is new, and "firewall off" is not resolved.
    let o = push_at(dir.path(), T0 + 600, &hook, |d| {
        d.fails("SYNO.Core.Security.Firewall", "get", 105)
    });
    let m = hook.last();
    assert_eq!(codes_of(&m["new"]), ["firewall_unreadable"]);
    assert_eq!(m["resolved"], json!([]));
    assert_eq!(o.exit, 1);
    // Readable and off again: unchanged for the webhook, the unreadable one is resolved.
    push_at(dir.path(), T0 + 1200, &hook, firewall_off);
    let m = hook.last();
    assert_eq!(codes_of(&m["resolved"]), ["firewall_unreadable"]);
    assert_eq!(m["new"], json!([]));
    // And the same when the whole NAS cannot be reached.
    let o = push_at(dir.path(), T0 + 1800, &hook, |d| {
        d.handle(|c| {
            (c.api == "SYNO.Core.System").then(|| Err(Error::Unreachable("no route".into())))
        })
    });
    assert_eq!(o.exit, 6);
    let m = hook.last();
    assert_eq!(codes_of(&m["new"]), ["nas_unreachable"]);
    assert_eq!(m["resolved"], json!([]));
    push_at(dir.path(), T0 + 2400, &hook, firewall_off);
    assert_eq!(codes_of(&hook.last()["resolved"]), ["nas_unreachable"]);
}

fn disk(status: &'static str) -> impl FnOnce(FakeDsm) -> FakeDsm {
    move |d| {
        d.on(
        "SYNO.Storage.CGI.Storage",
        "load_info",
        json!({"storagePools": [{"id": "pool_1", "status": "normal"}],
               "volumes": [{"id": "volume_1", "status": "normal"}],
               "disks": [{"id": "sata1", "longName": "Drive\u{1b}[2J 1", "status": status, "device": "/dev/sata1"}]}),
    )
    }
}

#[test]
fn a_condition_that_gets_worse_is_told_again() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    push_at(dir.path(), T0, &hook, disk("not_initialized"));
    assert_eq!(hook.last()["new"][0]["level"], "warning");
    push_at(dir.path(), T0 + 600, &hook, disk("not_initialized"));
    assert_eq!(hook.messages().len(), 1);
    push_at(dir.path(), T0 + 1200, &hook, disk("crashed"));
    assert_eq!(hook.last()["new"][0]["level"], "critical");
    assert_eq!(hook.messages().len(), 2);
}

#[test]
fn the_text_is_safe_but_the_json_keeps_the_name() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    let o = push_at(dir.path(), T0, &hook, disk("crashed"));
    let m = hook.last();
    assert!(
        !m["text"].as_str().unwrap().contains('\u{1b}'),
        "{}",
        m["text"]
    );
    assert_eq!(m["new"][0]["subject"], "Drive\u{1b}[2J 1");
    assert!(!o.text.contains('\u{1b}'));
    assert_eq!(o.data["findings"][0]["subject"], "Drive\u{1b}[2J 1");
}

#[test]
fn one_heartbeat_a_day_when_all_is_well() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    push_at(dir.path(), T0, &hook, same);
    let m = hook.last();
    assert_eq!(m["heartbeat"], true);
    let alone = push::body(
        "home",
        &push::Plan {
            heartbeat: true,
            ..push::Plan::default()
        },
        0,
        T0,
    );
    assert!(alone["text"].as_str().unwrap().contains("running"));
    for i in 1..20 {
        push_at(dir.path(), T0 + i * 600, &hook, same);
    }
    assert_eq!(hook.messages().len(), 1);
    push_at(dir.path(), T0 + DAY + 1, &hook, same);
    assert_eq!(hook.messages().len(), 2);
}

#[test]
fn events_reach_the_webhook_once() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    let nas = |up: &str| with_nas(&["Drive 1"], up, "2026-12-13 10:00:00", 10, "[]");
    push_at(dir.path(), T0, &hook, |_| nas("100:00:00"));
    push_at(dir.path(), T0 + 600, &hook, |_| nas("0:01:00"));
    assert_eq!(codes_of(&hook.last()["events"]), ["nas_restarted"]);
    push_at(dir.path(), T0 + 1200, &hook, |_| nas("0:11:00"));
    assert_eq!(hook.messages().len(), 2, "nothing new to say");
}

#[test]
fn push_needs_a_webhook_and_cannot_be_combined_with_no_update() {
    use clap::Parser;
    let dsm = healthy_at(T0);
    let ctx = dsm.ctx();
    let a = Args {
        push: true,
        ..args()
    };
    let e = run(&ctx, &a).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("alert.webhook_file"));
    assert!(
        dsm.calls().is_empty(),
        "the NAS is not asked before the configuration is known to work"
    );
    assert!(crate::cli::Cli::try_parse_from(["nasctl", "alert", "--push", "--no-update"]).is_err());
    assert!(
        crate::cli::Cli::try_parse_from(["nasctl", "alert", "--push", "--window", "5"]).is_ok()
    );
}

#[test]
fn the_webhook_file_is_read_before_the_nas_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hook.json");
    std::fs::write(&file, r#"{"url": "http://hooks.example.com/secret-token"}"#).unwrap();
    let dsm = healthy_at(T0);
    let mut ctx = dsm.ctx();
    ctx.config.alert.webhook_file = file.display().to_string();
    let e = run(
        &ctx,
        &Args {
            push: true,
            ..args()
        },
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(!e.to_string().contains("secret-token"));
    assert!(dsm.calls().is_empty());
}

#[test]
fn too_many_waiting_events_drop_the_oldest() {
    let mut state = State::default();
    let events: Vec<Finding> = (0..250)
        .map(|i| Finding::event("x", Level::Warning, "e", &i.to_string(), "m"))
        .collect();
    let plan = push::plan(&state, &[], &events, &|_| false, T0);
    push::apply(&mut state, &[], &plan, &|_| false, false, T0);
    assert_eq!(state.pending_events.len(), state::MAX_PENDING);
    assert_eq!(state.dropped_events, 50);
    assert_eq!(state.pending_events[0].finding.subject, "50");
    let body = push::body(
        "home",
        &push::plan(&state, &[], &[], &|_| false, T0),
        state.dropped_events,
        T0,
    );
    assert_eq!(body["dropped_events"], 50);
    assert!(body["text"].as_str().unwrap().contains("50 older event"));
    // Delivered at last.
    let plan = push::plan(&state, &[], &[], &|_| false, T0);
    push::apply(&mut state, &[], &plan, &|_| false, true, T0);
    assert!(state.pending_events.is_empty());
    assert_eq!(state.dropped_events, 0);
}

#[test]
fn the_state_remembers_what_the_webhook_was_told() {
    let dir = tempfile::tempdir().unwrap();
    let hook = Recorder::default();
    push_at(dir.path(), T0, &hook, firewall_off);
    let path = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(path).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["version"], 1);
    assert!(v["conditions"]["firewall_off|firewall"]["notified_at"].is_number());
}
