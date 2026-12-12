//! When a lock may go, and when a retention may be set.
use super::*;
use crate::commands::security::fake_nas::snapshot;

const RETENTION: &str = "SYNO.DisasterRecovery.Retention";

/// `docs` has a schedule, an immutable lock and one scheduled snapshot of this age.
fn locked(hours: Option<i64>) -> FakeNas {
    let nas = FakeNas::healthy();
    nas.set("/shares/docs/worm_lock_enable", json!(true));
    let taken: Vec<Value> = hours.into_iter().map(snapshot).collect();
    nas.set("/shares/docs/snapshots", json!(taken));
    nas
}

#[test]
fn a_lock_goes_only_when_scheduled_snapshots_fail_or_on_request() {
    let lock = |nas: &FakeNas| nas.get("/shares/docs/worm_lock_enable");
    let fix = |nas: &FakeNas, args: &Args| run(&ctx(nas), args, &open).unwrap();
    // DSM does not list the feature, but the snapshots come: the lock works.
    let nas = locked(Some(2));
    let o = fix(&nas, &Args::default());
    assert_eq!((lock(&nas), o.exit), (json!(true), 0), "{}", o.text);
    // Not a single one yet: the schedule may be new.
    let nas = locked(None);
    let o = fix(&nas, &Args::default());
    assert_eq!(lock(&nas), true);
    assert!(refused(&o, "--only snapshot-lock"), "{}", o.text);
    // Two days without a snapshot are the sign of a lock without support.
    let nas = locked(Some(48));
    fix(&nas, &Args::default());
    assert_eq!(lock(&nas), false);
    let nas = locked(Some(2));
    fix(&nas, &only(Change::SnapshotLock));
    assert_eq!(lock(&nas), false);
}

#[test]
fn a_doubtful_lock_is_mentioned_with_a_new_schedule() {
    let nas = FakeNas::weak(&[]);
    nas.set("/shares/docs/worm_lock_enable", json!(true));
    let o = run(&ctx(&nas), &only(Change::Snapshots), &open).unwrap();
    assert_eq!(nas.get("/shares/docs/worm_lock_enable"), true);
    assert_eq!(nas.get("/shares/docs/schedule/task_id"), 9);
    let step = &o.data["plan"][0];
    assert_eq!(step["target"], "docs");
    assert!(step["notes"][0].as_str().unwrap().contains("lock is on"));
}

#[test]
fn a_retention_never_deletes_existing_snapshots_unasked() {
    let manual = |hours| {
        let mut s = snapshot(hours);
        s["schedule_snapshot"] = json!(false);
        s
    };
    let policy = |nas: &FakeNas| nas.get("/shares/docs/retention/policyType");
    for old in [json!([manual(15 * 24)]), json!([{"time": "?"}])] {
        let nas = FakeNas::weak(&[]);
        nas.set("/shares/docs/snapshots", old.clone());
        let o = run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        assert_eq!(policy(&nas), 0, "{old}");
        assert!(refused(&o, "--accept-snapshot-rotation"), "{}", o.text);
        // The schedule and the other share do not depend on it.
        assert_eq!(nas.get("/shares/docs/schedule/task_id"), 9);
        assert_eq!(nas.get("/shares/homes/retention/policyType"), 64);
        run(&ctx(&nas), &snapshot_args(true), &open).unwrap();
        let nas = FakeNas::weak(&[]);
        nas.set("/shares/docs/snapshots", old);
        run(&ctx(&nas), &snapshot_args(true), &open).unwrap();
        assert_eq!(policy(&nas), 64);
    }
    let nas = FakeNas::weak(&[]);
    nas.set("/shares/docs/snapshots", json!([manual(13 * 24)]));
    run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
    assert_eq!(policy(&nas), 64);
}

#[test]
fn only_a_missing_api_means_that_there_is_no_retention() {
    for (code, refusals) in [(102, 0), (103, 2), (104, 2)] {
        let mut nas = FakeNas::weak(&[]);
        nas.dsm = nas.dsm.fails(RETENTION, "get", code);
        let o = run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        let n = o.data["refused"].as_array().unwrap().len();
        assert_eq!(n, refusals, "{code}: {}", o.text);
        assert!(rotates(&nas).is_empty());
    }
}

#[test]
fn a_retention_that_dsm_stores_differently_is_taken_back() {
    let setup = |restores: bool| {
        let mut nas = FakeNas::weak(&[]);
        let state = nas.clone();
        let mut first = true;
        nas.dsm = nas.dsm.handle(move |c| {
            if c.api != RETENTION || c.method != "set" || c.params["name"] != "docs" {
                return None;
            }
            if std::mem::take(&mut first) || !restores {
                // "Keep one day" instead of what was asked for.
                state.set(
                    "/shares/docs/retention",
                    json!({"policyType": 64, "retainDay": 1}),
                );
                return Some(Ok(Value::Null));
            }
            None
        });
        let o = run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        let results = o.data["results"].as_array().unwrap().clone();
        let failed = results.iter().find(|r| r["ok"] == false).unwrap();
        assert_eq!(failed["target"], "docs (retention)");
        (nas, failed["message"].as_str().unwrap().to_string())
    };
    let (nas, message) = setup(true);
    assert_eq!(nas.get("/shares/docs/retention/policyType"), 0);
    assert!(message.contains("set again"), "{message}");
    let (_, message) = setup(false);
    assert!(message.contains("may delete snapshots"), "{message}");
}
