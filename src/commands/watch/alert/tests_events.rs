use super::tests::{
    T0, args, codes, find, findings, healthy, ok_line, run_at, run_plain, signin, with_nas,
    without_snapshots,
};
use super::*;
use crate::testing::FakeDsm;
use serde_json::{Value, json};

#[test]
fn restart_disk_loss_and_power_cycles_are_events_that_come_once() {
    let dir = tempfile::tempdir().unwrap();
    let two = ["Drive 1", "Drive 2"];
    let t = "2026-12-13 10:00:00";
    // First run: only the baseline.
    let o = run_plain(&with_nas(&two, "100:00:00", t, 10, "[]"), dir.path(), T0);
    assert_eq!(o.data["first_run"], true);
    // Ten minutes later, nothing changed.
    let o = run_plain(
        &with_nas(&two, "100:10:00", t, 10, "[]"),
        dir.path(),
        T0 + 600,
    );
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    // A disk lost power without a restart, and another one is gone.
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:20:00", t, 12, "[]"),
        dir.path(),
        T0 + 1200,
    );
    let f = find(&o, "disk_power_cycle");
    assert_eq!(
        (f["kind"].as_str(), f["subject"].as_str()),
        (Some("event"), Some("Drive 1"))
    );
    assert_eq!(find(&o, "disk_gone")["subject"], "Drive 2");
    assert_eq!(find(&o, "disk_gone")["level"], "critical");
    assert_eq!(o.exit, 1);
    // Events come once.
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:30:00", t, 12, "[]"),
        dir.path(),
        T0 + 1800,
    );
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    // A restart explains a higher count.
    let o = run_plain(
        &with_nas(&["Drive 1"], "0:05:00", t, 13, "[]"),
        dir.path(),
        T0 + 2400,
    );
    let c = codes(&o);
    assert!(
        c.contains(&"nas_restarted".to_string()) && !c.contains(&"disk_power_cycle".to_string()),
        "{c:?}"
    );
    let o = run_plain(
        &with_nas(&["Drive 1"], "0:15:00", t, 13, "[]"),
        dir.path(),
        T0 + 3000,
    );
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
}

#[test]
fn external_sign_ins_are_events_and_are_not_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let outside = signin("2026/12/13 10:00:00", &ok_line("bob", "203.0.113.9"));
    let inside = signin("2026/12/13 10:01:00", &ok_line("amy", "192.168.1.5"));
    let log = serde_json::to_string(&[inside, outside]).unwrap();
    let nas = |time: &str| with_nas(&["Drive 1"], "100:00:00", time, 10, &log);
    // The first run does not report events, even with an external sign-in in the log.
    let o = run_plain(&nas("2026-12-13 09:00:00"), dir.path(), T0);
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    // Ten minutes later (NAS time 10:10): the sign-in at 10:00 is after the last run.
    let o = run_at(
        &nas("2026-12-13 10:10:00"),
        dir.path(),
        T0 + 600,
        &args(),
        |_| {},
    );
    let f = find(&o, "external_signin");
    assert_eq!(
        (f["level"].as_str(), f["kind"].as_str()),
        (Some("critical"), Some("event"))
    );
    assert_eq!(f["subject"], "bob from 203.0.113.9");
    assert_eq!(
        findings(&o)
            .iter()
            .filter(|f| f["code"] == "external_signin")
            .count(),
        1
    );
    // The same line is still in the log of the next run, at the edge of its period: seen.
    let log2 = serde_json::to_string(&[signin(
        "2026/12/13 10:10:00",
        &ok_line("eve", "203.0.113.9"),
    )])
    .unwrap();
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:00:00", "2026-12-13 10:20:00", 10, &log2),
        dir.path(),
        T0 + 1200,
    );
    assert!(
        codes(&o).contains(&"external_signin".to_string()),
        "reported at its first sight"
    );
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:00:00", "2026-12-13 10:30:00", 10, &log2),
        dir.path(),
        T0 + 1800,
    );
    assert!(
        !codes(&o).contains(&"external_signin".to_string()),
        "the next run starts at 10:20"
    );
}

#[test]
fn a_sign_in_on_the_edge_of_two_runs_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    run_plain(&healthy(), dir.path(), T0);
    let line = signin("2026/12/13 10:00:00", &ok_line("bob", "203.0.113.9"));
    let log = serde_json::to_string(&[line]).unwrap();
    // Both runs see the line, the second because its period starts at the first run's clock.
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:00:00", "2026-12-13 10:00:00", 10, &log),
        dir.path(),
        T0 + 600,
    );
    assert!(codes(&o).contains(&"external_signin".to_string()));
    let o = run_plain(
        &with_nas(&["Drive 1"], "100:00:00", "2026-12-13 10:10:00", 10, &log),
        dir.path(),
        T0 + 1200,
    );
    assert!(!codes(&o).contains(&"external_signin".to_string()));
}

#[test]
fn since_and_no_update() {
    let dir = tempfile::tempdir().unwrap();
    let line = signin("2026/12/13 09:30:00", &ok_line("bob", "203.0.113.9"));
    let log = serde_json::to_string(&[line]).unwrap();
    let nas = || with_nas(&["Drive 1"], "100:00:00", "2026-12-13 10:00:00", 10, &log);
    // `--since` on the first run looks into the log.
    let a = Args {
        since: Some("2h".into()),
        ..args()
    };
    let o = run_at(&nas(), dir.path(), T0, &a, |_| {});
    assert!(codes(&o).contains(&"external_signin".to_string()));
    // Look without consuming: neither state nor lock is touched.
    let dir2 = tempfile::tempdir().unwrap();
    let a = Args {
        no_update: true,
        ..args()
    };
    let o = run_at(&nas(), dir2.path(), T0, &a, |_| {});
    assert_eq!(o.data["state"]["written"], false);
    assert_eq!(std::fs::read_dir(dir2.path()).unwrap().count(), 0);
    assert!(o.text.contains("--no-update"));
    // An absolute time works too.
    let a = Args {
        since: Some("2026-12-13 09:00".into()),
        ..args()
    };
    let o = run_at(&nas(), dir2.path(), T0, &a, |_| {});
    assert!(codes(&o).contains(&"external_signin".to_string()));
}

#[test]
fn a_failed_log_read_does_not_move_the_baseline() {
    let dir = tempfile::tempdir().unwrap();
    run_plain(&healthy(), dir.path(), T0);
    let before = std::fs::read_to_string(
        std::fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
    )
    .unwrap();
    let dsm = healthy().on(
        "SYNO.Core.SyslogClient.Log",
        "list",
        json!({"items": [], "total": 0}),
    );
    let dsm = dsm.fails("SYNO.Core.SyslogClient.Log", "list", 105);
    let o = run_plain(&dsm, dir.path(), T0 + 600);
    assert!(codes(&o).contains(&"signin_log_unreadable".to_string()));
    let path = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let after: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let before: Value = serde_json::from_str(&before).unwrap();
    assert_eq!(
        after["nas_time"], before["nas_time"],
        "the period of the failed read is read again next time"
    );
}

#[test]
fn a_corrupt_state_is_set_aside_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    run_plain(&healthy(), dir.path(), T0);
    let path = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(&path, b"{{{").unwrap();
    let o = run_plain(&healthy(), dir.path(), T0 + 600);
    let f = find(&o, "state_corrupt");
    assert_eq!(
        (f["kind"].as_str(), f["level"].as_str()),
        (Some("event"), Some("warning"))
    );
    assert_eq!(o.data["first_run"], true);
    assert_eq!(o.exit, 1);
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into())
        .collect();
    assert!(names.iter().any(|n| n.contains(".corrupt-")), "{names:?}");
    // Next run is clean.
    let o = run_plain(&healthy(), dir.path(), T0 + 1200);
    assert!(!codes(&o).contains(&"state_corrupt".to_string()));
}

#[test]
fn one_run_at_a_time_and_bad_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let dsm = healthy();
    let mut ctx = dsm.ctx();
    ctx.config.nas.origins = vec!["https://192.0.2.10:5001".into()];
    let env = Env {
        state_dir: dir.path().to_path_buf(),
        now: T0,
        sender: None,
    };
    let lock = Lock::acquire(&Paths::new(dir.path(), &ctx.config).lock).unwrap();
    let e = run_with(&ctx, &args(), &env).unwrap_err();
    assert!(e.to_string().contains("in progress"), "{e}");
    assert!(dsm.calls().is_empty(), "a second run asks the NAS nothing");
    drop(lock);
    assert!(run_with(&ctx, &args(), &env).is_ok());

    for bad in [
        Args {
            window: 0,
            ..args()
        },
        Args {
            window: 100_000,
            ..args()
        },
        Args {
            since: Some("yesterday".into()),
            ..args()
        },
    ] {
        assert_eq!(run(&ctx, &bad).unwrap_err().exit_code(), 2);
    }
}

#[test]
fn a_nas_that_cannot_be_reached_is_critical_and_exits_with_the_reason() {
    for (error, exit, code) in [
        (
            Error::Unreachable("no route to 192.0.2.10".into()),
            6,
            "nas_unreachable",
        ),
        (Error::SignIn("wrong password".into()), 4, "signin_rejected"),
        (Error::AutoBlocked, 5, "auto_blocked"),
        (
            Error::need("no password", &["password"]),
            3,
            "access_unavailable",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let message = error.to_string();
        let shared = std::sync::Mutex::new(Some(error));
        let dsm = FakeDsm::new().handle(move |c| {
            (c.api == "SYNO.Core.System").then(|| {
                Err(shared
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| Error::failed("again")))
            })
        });
        let o = run_plain(&dsm, dir.path(), T0);
        assert_eq!(o.exit, exit, "{code}");
        let all = findings(&o);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(
            (all[0]["code"].as_str(), all[0]["level"].as_str()),
            (Some(code), Some("critical"))
        );
        assert!(all[0]["message"].as_str().unwrap().contains(&message));
        assert_eq!(dsm.calls().len(), 1, "nothing else is tried");
        assert!(o.text.contains("could not be checked at all"));
    }
}
