//! Defects found in review, each with the run that shows it.
use super::tests::{
    T0, args, codes, find, findings, healthy_at, ok_line, run_at, signin, with_nas,
};
use super::*;
use crate::testing::FakeDsm;
use serde_json::{Value, json};
use std::path::Path;

fn state_of(dir: &Path) -> Value {
    let file = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .expect("a state file");
    serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
}

fn nas(up: i64, time: &str, items: &[Value]) -> FakeDsm {
    let items = serde_json::to_string(items).unwrap();
    with_nas(
        &["Drive 1"],
        &(100 * 3600 + up).to_string(),
        time,
        10,
        &items,
    )
}

fn external(time: &str) -> Value {
    signin(time, &ok_line("bob", "203.0.113.9"))
}

#[test]
fn a_first_run_that_could_not_read_the_log_does_not_block_sign_in_events_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let broken =
        nas(0, "2026-12-13 10:00:00", &[]).fails("SYNO.Core.SyslogClient.Log", "list", 105);
    let o = run_at(&broken, dir.path(), T0, &args(), |_| {});
    assert!(codes(&o).contains(&"signin_log_unreadable".to_string()));
    assert!(state_of(dir.path())["nas_time"].is_null());
    // The log works now. This is a first run for the sign-ins, not an error.
    let o = run_at(
        &nas(600, "2026-12-13 10:10:00", &[]),
        dir.path(),
        T0 + 600,
        &args(),
        |_| {},
    );
    assert!(
        !codes(&o).contains(&"signin_events_unreadable".to_string()),
        "{:?}",
        codes(&o)
    );
    assert_eq!(state_of(dir.path())["nas_time"], "2026-12-13 10:10:00");
    let late = [external("2026/12/13 10:15:00")];
    let o = run_at(
        &nas(1200, "2026-12-13 10:20:00", &late),
        dir.path(),
        T0 + 1200,
        &args(),
        |_| {},
    );
    assert_eq!(
        find(&o, "external_signin")["subject"],
        "bob from 203.0.113.9"
    );
}

#[test]
fn a_log_in_another_wording_is_unreadable_and_the_baseline_stays() {
    let dir = tempfile::tempdir().unwrap();
    run_at(
        &nas(0, "2026-12-13 10:00:00", &[]),
        dir.path(),
        T0,
        &args(),
        |_| {},
    );
    let odd = [signin(
        "2026/12/13 10:05:00",
        "Benutzer [bob] hat sich von [203.0.113.9] angemeldet",
    )];
    let o = run_at(
        &nas(600, "2026-12-13 10:10:00", &odd),
        dir.path(),
        T0 + 600,
        &args(),
        |_| {},
    );
    let f = find(&o, "signin_log_unreadable");
    assert!(
        f["message"]
            .as_str()
            .unwrap()
            .contains("none reads as a sign-in")
    );
    assert_eq!(state_of(dir.path())["nas_time"], "2026-12-13 10:00:00");
    assert_eq!(o.exit, 1);
}

#[test]
fn since_never_moves_the_baseline_past_sign_ins_nobody_looked_at() {
    let dir = tempfile::tempdir().unwrap();
    run_at(
        &nas(0, "2026-12-13 10:00:00", &[]),
        dir.path(),
        T0,
        &args(),
        |_| {},
    );
    // Two hours later a manual look at the last 30 minutes. The sign-in at 10:30 is older
    // than that, but nobody has seen it yet.
    let log = [external("2026/12/13 10:30:00")];
    let a = Args {
        since: Some("30m".into()),
        ..args()
    };
    let o = run_at(
        &nas(7200, "2026-12-13 12:00:00", &log),
        dir.path(),
        T0 + 7200,
        &a,
        |_| {},
    );
    assert!(
        codes(&o).contains(&"external_signin".to_string()),
        "{:?}",
        codes(&o)
    );
}

#[test]
fn a_manual_run_leaves_its_events_for_the_push_job() {
    use super::tests_push::Recorder;
    let dir = tempfile::tempdir().unwrap();
    let named = |c: &mut Ctx| {
        c.config.nas.name = "home".into();
        c.config.alert.webhook_file = "/etc/nasctl/webhook.json".into();
    };
    run_at(
        &nas(0, "2026-12-13 10:00:00", &[]),
        dir.path(),
        T0,
        &args(),
        named,
    );
    // The NAS restarted; a person looks at it without --push.
    let o = run_at(
        &nas(-1000, "2026-12-13 10:10:00", &[]),
        dir.path(),
        T0 + 600,
        &args(),
        named,
    );
    assert!(codes(&o).contains(&"nas_restarted".to_string()));
    let pending = state_of(dir.path())["pending_events"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(pending, 1);
    // The next push run hears of it, once.
    let hook = Recorder::default();
    let up = 100 * 3600 - 1000 + 600;
    super::tests_push::push_at(dir.path(), T0 + 1200, &hook, |_| {
        nas(up, "2026-12-13 10:20:00", &[])
    });
    let m = hook.last();
    assert_eq!(m["events"].as_array().unwrap().len(), 1, "{m}");
    assert_eq!(m["events"][0]["code"], "nas_restarted");
    assert!(
        state_of(dir.path())["pending_events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Without a webhook there is nobody to queue for, and `--no-update` writes nothing.
    let dir2 = tempfile::tempdir().unwrap();
    let plain = |c: &mut Ctx| c.config.nas.name = "home".into();
    run_at(
        &nas(0, "2026-12-13 10:00:00", &[]),
        dir2.path(),
        T0,
        &args(),
        plain,
    );
    run_at(
        &nas(-1000, "2026-12-13 10:10:00", &[]),
        dir2.path(),
        T0 + 600,
        &args(),
        plain,
    );
    assert!(
        state_of(dir2.path())["pending_events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

fn entries(n: u64, start: u64, time: &'static str) -> Value {
    let items: Vec<Value> = (start..start + n)
        .map(|_| signin(time, &ok_line("amy", "192.168.1.5")))
        .collect();
    json!({"items": items, "total": 100_000})
}

#[test]
fn a_log_over_the_limit_is_reported_once_and_the_baseline_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    run_at(
        &nas(0, "2026-12-13 10:00:00", &[]),
        dir.path(),
        T0,
        &args(),
        |_| {},
    );
    let flood = |d: FakeDsm| {
        d.handle(|c| {
            (c.api == "SYNO.Core.SyslogClient.Log").then(|| {
                let start = c.params["start"].as_u64().unwrap();
                let n = c.params["limit"].as_u64().unwrap();
                Ok(entries(n, start, "2026/12/13 10:05:00"))
            })
        })
    };
    let o = run_at(
        &flood(nas(600, "2026-12-13 10:10:00", &[])),
        dir.path(),
        T0 + 600,
        &args(),
        |_| {},
    );
    let f = find(&o, "signin_log_truncated");
    assert_eq!(f["kind"], "event");
    assert!(!codes(&o).contains(&"signin_log_unreadable".to_string()));
    assert_eq!(
        state_of(dir.path())["nas_time"],
        "2026-12-13 10:10:00",
        "the period is not read again"
    );
    // Same log, next run: its entries are older than the period now.
    let o = run_at(
        &flood(nas(1200, "2026-12-13 10:20:00", &[])),
        dir.path(),
        T0 + 1200,
        &args(),
        |_| {},
    );
    assert!(
        !codes(&o).contains(&"signin_log_truncated".to_string()),
        "{:?}",
        codes(&o)
    );
    assert_eq!(state_of(dir.path())["nas_time"], "2026-12-13 10:20:00");
}

fn refused(error: fn() -> Error) -> FakeDsm {
    FakeDsm::new().handle(move |c| (c.api == "SYNO.Core.System").then(|| Err(error())))
}

#[test]
fn rejected_sign_ins_are_not_repeated_by_an_unattended_run() {
    let dir = tempfile::tempdir().unwrap();
    let wrong = || Error::SignIn("wrong password".into());
    let dsm = refused(wrong);
    let o = run_at(&dsm, dir.path(), T0, &args(), |_| {});
    assert_eq!(o.exit, 4);
    assert_eq!(dsm.calls().len(), 1);
    let s = state_of(dir.path());
    assert_eq!(
        (s["signin_failures"].as_u64(), s["signin_retry_at"].as_i64()),
        (Some(1), Some(T0 + 600))
    );
    // Two minutes later the timer fires again: same answer, the NAS is not contacted.
    let dsm = refused(wrong);
    let o = run_at(&dsm, dir.path(), T0 + 120, &args(), |_| {});
    assert_eq!(o.exit, 4);
    assert!(dsm.calls().is_empty());
    let f = &findings(&o)[0];
    assert_eq!(f["code"], "signin_rejected");
    assert!(
        f["message"]
            .as_str()
            .unwrap()
            .contains("Not trying again until 2027-01-15T08:10:00Z"),
        "{f}"
    );
    assert!(f["message"].as_str().unwrap().contains("wrong password"));
    assert_eq!(
        state_of(dir.path())["signin_failures"],
        1,
        "a paused run is not an attempt"
    );
    // A person in a terminal tries at once; the next pause is twice as long.
    let dsm = refused(wrong);
    let o = run_at(&dsm, dir.path(), T0 + 180, &args(), |c| c.no_input = false);
    assert_eq!((o.exit, dsm.calls().len()), (4, 1));
    assert_eq!(state_of(dir.path())["signin_retry_at"], T0 + 180 + 1200);
    // After the pause the unattended run tries again, and a good sign-in clears everything.
    let dsm = healthy_at(T0 + 5000);
    let o = run_at(&dsm, dir.path(), T0 + 5000, &args(), |_| {});
    assert!(!dsm.calls().is_empty());
    assert_ne!(o.exit, 4);
    let s = state_of(dir.path());
    assert_eq!(
        (
            s["signin_failures"].as_u64(),
            s["signin_retry_at"].is_null()
        ),
        (Some(0), true)
    );
}

#[test]
fn auto_block_counts_too_but_an_unreachable_nas_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let o = run_at(
        &refused(|| Error::AutoBlocked),
        dir.path(),
        T0,
        &args(),
        |_| {},
    );
    assert_eq!(o.exit, 5);
    assert_eq!(state_of(dir.path())["signin_failures"], 1);
    let dir = tempfile::tempdir().unwrap();
    let o = run_at(
        &refused(|| Error::Unreachable("no route".into())),
        dir.path(),
        T0,
        &args(),
        |_| {},
    );
    assert_eq!(o.exit, 6);
    let s = state_of(dir.path());
    assert_eq!(
        (
            s["signin_failures"].as_u64(),
            s["signin_retry_at"].is_null()
        ),
        (Some(0), true)
    );
}

#[test]
fn the_pause_doubles_up_to_six_hours() {
    let pauses: Vec<i64> = (1..=8).map(state::signin_pause).collect();
    assert_eq!(pauses, [600, 1200, 2400, 4800, 9600, 19200, 21600, 21600]);
    assert_eq!(state::signin_pause(u32::MAX), 21600);
}

#[test]
fn no_update_does_not_rename_a_corrupt_baseline() {
    let dir = tempfile::tempdir().unwrap();
    run_at(&healthy_at(T0), dir.path(), T0, &args(), |_| {});
    let path = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(&path, b"{{{").unwrap();
    let a = Args {
        no_update: true,
        ..args()
    };
    let o = run_at(&healthy_at(T0 + 600), dir.path(), T0 + 600, &a, |_| {});
    assert!(
        find(&o, "state_corrupt")["message"]
            .as_str()
            .unwrap()
            .contains("left in place")
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"{{{");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn alert_and_health_judge_the_ups_alike() {
    use crate::commands::inspect::finding::Level as Health;
    use crate::commands::inspect::health::parts;
    for (status, alert_codes, health) in [
        ("OL", &[][..], Health::Ok),
        ("OL CHRG", &[][..], Health::Ok),
        ("online", &[][..], Health::Ok),
        ("OB DISCHRG", &["ups_on_battery"][..], Health::Warning),
        ("on_battery", &["ups_on_battery"][..], Health::Warning),
        ("OB LB", &["ups_low_battery"][..], Health::Failure),
        ("low_battery", &["ups_low_battery"][..], Health::Failure),
    ] {
        let answer = json!({"enable": true, "status": status});
        let got: Vec<String> = conditions::ups(&FakeDsm::new().on(
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            answer.clone(),
        ))
        .iter()
        .map(|f| f.code.clone())
        .collect();
        assert_eq!(got, alert_codes, "{status}");
        assert_eq!(parts::ups(Ok(answer)).level, health, "{status}");
    }
}
