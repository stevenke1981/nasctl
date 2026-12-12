use super::*;
use crate::commands::security::address::Connect;
use crate::commands::security::fake_nas::{FakeNas, ME, log};
use crate::dsm::Call;
use crate::testing::FakeRoot;
use serde_json::{Value, json};
use std::cell::Cell;

fn open(_: &str, _: u16) -> bool {
    true
}

/// A context that confirms, and whose root scripts disable `admin` like DSM does.
fn ctx(nas: &FakeNas) -> Ctx {
    let mut ctx = nas.dsm.ctx();
    ctx.yes = true;
    let n = nas.clone();
    ctx.root = Box::new(FakeRoot::new(move |job| {
        assert!(job.script.contains("method=set") && job.script.contains("'\"admin\"'"));
        n.set("/users/0/expired", json!("now"));
        Ok(crate::root::RootOutput {
            exit: 0,
            output: String::new(),
        })
    }));
    ctx
}

fn only(change: Change) -> Args {
    Args {
        only: vec![change],
        ..Args::default()
    }
}

fn labels(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .map(|c| c.label().replace("SYNO.", ""))
        .collect()
}

fn refused(o: &Outcome, part: &str) -> bool {
    o.data["refused"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["reason"].as_str().unwrap().contains(part))
}

#[test]
fn fixes_everything_in_a_safe_order() {
    let nas = FakeNas::weak(&[]);
    let o = run(&ctx(&nas), &Args::default(), &open).unwrap();
    for r in o.data["results"].as_array().unwrap() {
        assert_eq!(r["ok"], true, "{r}");
    }
    assert_eq!(o.data["refused"], json!([]));
    assert_eq!(
        labels(&nas.dsm.writes()),
        [
            "Core.Share.Snapshot set_schedule",
            "DisasterRecovery.Retention set",
            "Core.Share.Snapshot set_schedule",
            "DisasterRecovery.Retention set",
            "Core.Package.Control stop",
            "Core.FileServ.SMB set",
            "Core.QuickConnect set",
            "Core.QuickConnect.Upnp set",
            "Core.PortForwarding.Rules save",
            "Core.Security.AutoBlock.Rules create",
            "Core.Security.AutoBlock set",
            "Core.Security.Firewall.Profile set",
            "Core.Security.Firewall.Profile.Apply start",
            "Core.Security.Firewall.Profile.Apply stop",
        ]
    );
    let retention = nas.get("/shares/docs/retention");
    assert_eq!(retention["policyType"], 64);
    assert_eq!(retention["retainDay"], 14);
    assert_eq!(retention["hourly"], 1, "fields DSM returned are kept");
    assert_eq!(nas.get("/rules/0/enable"), false);
    assert_eq!(nas.get("/rules").as_array().unwrap().len(), 2);
    assert_eq!(nas.get("/users/0/expired"), "now");
    assert_eq!(nas.get("/packages/1/additional/status"), "running");
    assert_eq!(nas.get("/active/eth0/policy"), "drop");
    assert!(!audit::has_fail(
        &audit::run(
            &nas.dsm.ctx(),
            &Options {
                fresh_schedules: vec!["docs".into(), "homes".into()],
                ..Options::default()
            },
            &open
        )
        .unwrap()
    ));
    assert_eq!(o.exit, 0, "{}", o.text);
}

#[test]
fn nothing_is_written_without_confirmation_or_in_a_dry_run() {
    let nas = FakeNas::weak(&[]);
    let e = run(&nas.dsm.ctx(), &Args::default(), &open).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(nas.dsm.writes().is_empty());
    let args = Args {
        dry_run: true,
        ..Args::default()
    };
    let mut c = nas.dsm.ctx();
    c.yes = true;
    let o = run(&c.read_only(), &args, &open).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["plan"].as_array().unwrap().len(), 11);
    assert!(nas.dsm.writes().is_empty());
    assert!(
        o.text
            .contains("SYNO.Core.FileServ.SMB set {\"smb_max_protocol\":3")
    );
}

#[test]
fn a_healthy_nas_is_left_alone() {
    let nas = FakeNas::healthy();
    let o = run(&ctx(&nas), &Args::default(), &open).unwrap();
    assert_eq!(o.exit, 0);
    assert_eq!(o.data["plan"], json!([]));
    assert!(nas.dsm.writes().is_empty());
}

#[test]
fn only_and_skip() {
    let nas = FakeNas::weak(&[]);
    run(&ctx(&nas), &only(Change::Smb1), &open).unwrap();
    assert_eq!(labels(&nas.dsm.writes()), ["Core.FileServ.SMB set"]);
    let args = Args {
        only: vec![Change::Smb1, Change::Router],
        skip: vec![Change::Smb1],
        ..Args::default()
    };
    let nas = FakeNas::weak(&[]);
    run(&ctx(&nas), &args, &open).unwrap();
    assert_eq!(
        labels(&nas.dsm.writes()),
        ["Core.PortForwarding.Rules save"]
    );
}

// --- evidence first ---------------------------------------------------------------------------

fn snapshot_args(accept: bool) -> Args {
    Args {
        only: vec![Change::SnapshotLock, Change::Snapshots],
        accept_snapshot_rotation: accept,
        ..Args::default()
    }
}

/// Calls after which DSM may delete old snapshots.
fn rotates(nas: &FakeNas) -> Vec<String> {
    labels(&nas.dsm.writes())
        .into_iter()
        .filter(|l| l.contains("Retention"))
        .collect()
}

#[test]
fn encrypted_files_keep_old_snapshots_safe() {
    let nas = FakeNas::weak(&["/docs/a.L0CK3D"]);
    let o = run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
    // A schedule alone deletes nothing, so it is still created.
    assert_eq!(
        labels(&nas.dsm.writes()),
        ["Core.Share.Snapshot set_schedule"; 2]
    );
    assert!(refused(&o, "a.L0CK3D"));
    assert_eq!(o.exit, 1);
    assert!(o.text.contains("incident contain"));
    let nas = FakeNas::weak(&["/docs/a.L0CK3D"]);
    run(&ctx(&nas), &snapshot_args(true), &open).unwrap();
    assert_eq!(rotates(&nas).len(), 2);
}

#[test]
fn an_incomplete_search_is_no_evidence() {
    const SEARCH: &str = "SYNO.FileStation.Search";
    let cases: [fn(&mut FakeNas); 4] = [
        |n| n.dsm = n.dsm.clone().fails(SEARCH, "start", 400),
        |n| {
            n.dsm = n
                .dsm
                .clone()
                .on(SEARCH, "list", json!({"files": [], "total": 0}))
        },
        |n| {
            n.dsm = n
                .dsm
                .clone()
                .fails("SYNO.FileStation.List", "list_share", 105)
        },
        |n| {
            n.dsm = n.dsm.clone().on(
                "SYNO.FileStation.List",
                "list_share",
                json!({"shares": [{"path": "/docs"}]}),
            );
        },
    ];
    for (i, broken) in cases.into_iter().enumerate() {
        if i == 1 {
            // Waits for the time limit, which is real time; covered by ransom_scan's tests.
            continue;
        }
        let mut nas = FakeNas::weak(&[]);
        broken(&mut nas);
        let o = run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        assert!(rotates(&nas).is_empty(), "case {i}");
        assert!(!o.data["refused"].as_array().unwrap().is_empty());
    }
}

#[test]
fn an_existing_retention_makes_every_snapshot_change_depend_on_evidence() {
    for policy in [json!(8), json!(null)] {
        let setup = |traces| {
            let nas = FakeNas::weak(traces);
            for s in ["docs", "homes"] {
                nas.set(&format!("/shares/{s}/retention/policyType"), policy.clone());
                nas.set(&format!("/shares/{s}/worm_lock_enable"), json!(true));
            }
            nas
        };
        let nas = setup(&["/docs/read-me3.txt"]);
        run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        assert!(
            nas.dsm.writes().is_empty(),
            "{:?}",
            labels(&nas.dsm.writes())
        );
        let nas = setup(&[]);
        run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
        assert_eq!(nas.get("/shares/docs/worm_lock_enable"), false);
        assert_eq!(nas.get("/shares/docs/schedule/task_id"), 9);
        // An existing or unknown retention is never replaced.
        assert_eq!(nas.get("/shares/docs/retention/policyType"), policy);
    }
}

#[test]
fn a_supported_lock_and_an_existing_schedule_stay() {
    let nas = FakeNas::healthy();
    nas.set("/worm", json!(true));
    nas.set("/shares/docs/worm_lock_enable", json!(true));
    run(&ctx(&nas), &snapshot_args(false), &open).unwrap();
    assert!(nas.dsm.writes().is_empty());
    // Without the lock change, a schedule would silently do nothing.
    let nas = FakeNas::weak(&[]);
    nas.set("/shares/docs/worm_lock_enable", json!(true));
    let o = run(&ctx(&nas), &only(Change::Snapshots), &open).unwrap();
    assert!(refused(&o, "lock has to go first"));
    assert_eq!(nas.get("/shares/docs/schedule/task_id"), -1);
}

#[test]
fn a_retention_of_zero_days_is_refused() {
    let nas = FakeNas::weak(&[]);
    let mut c = ctx(&nas);
    c.config.snapshots.retain_days = 0;
    assert_eq!(run(&c, &Args::default(), &open).unwrap_err().exit_code(), 2);
    assert!(nas.dsm.calls().is_empty());
}

// --- no lock-out ------------------------------------------------------------------------------

#[test]
fn the_firewall_is_refused_unless_this_computer_stays_in() {
    let cases = [
        (json!([log("127.0.0.1", "ops", true)]), "reverse proxy"),
        (json!([log("203.0.113.9", "ops", true)]), "public address"),
        (json!([log("fd00::5", "ops", true)]), "IPv6"),
        (json!([log("192.168.1.10", "ops", true)]), "NAS itself"),
        (json!([log(ME, "somebody", true)]), "no sign-in"),
        (json!([log(ME, "ops", false)]), "no sign-in"),
        (
            json!([log(ME, "ops", true), log("203.0.113.9", "ops", true)]),
            "public address",
        ),
    ];
    for (entries, why) in cases {
        let nas = FakeNas::weak(&[]);
        nas.set("/log", entries.clone());
        let o = run(&ctx(&nas), &only(Change::Firewall), &open).unwrap();
        assert!(refused(&o, why), "{why}: {}", o.text);
        assert!(nas.dsm.writes().is_empty());
        let force = Args {
            force_firewall: true,
            ..only(Change::Firewall)
        };
        let o = run(&ctx(&nas), &force, &open).unwrap();
        assert_eq!(o.data["results"][0]["ok"], true, "{}", o.text);
    }
}

#[test]
fn too_wide_networks_are_refused_even_by_force() {
    for wide in ["0.0.0.0/0", "10.0.0.0/7", "203.0.112.0/20"] {
        let nas = FakeNas::weak(&[]);
        let mut c = ctx(&nas);
        c.config.nas.allowed_networks = vec!["192.168.1.0/24".into(), wide.into()];
        let args = Args {
            force_firewall: true,
            only: vec![Change::Firewall, Change::Autoblock],
            ..Args::default()
        };
        let o = run(&c, &args, &open).unwrap();
        assert_eq!(o.data["refused"].as_array().unwrap().len(), 2, "{}", o.text);
        assert!(nas.dsm.writes().is_empty());
    }
}

fn firewall_step(nas: &FakeNas, connect: Connect) -> Value {
    let o = run(&ctx(nas), &only(Change::Firewall), connect).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["results"][0]["ok"], false);
    o.data["results"][0]["message"].clone()
}

#[test]
fn rules_that_dsm_garbles_are_never_applied() {
    let mut nas = FakeNas::weak(&[]);
    let old = nas.get("/profile");
    let state = nas.clone();
    let mut first = true;
    nas.dsm = nas.dsm.handle(move |c| {
        if first && c.api.ends_with("Firewall.Profile") && c.method == "set" {
            first = false;
            let mut p = c.params["profile"].clone();
            for r in p["global"]["rules"].as_array_mut().unwrap() {
                r["source_ip"] = json!("");
            }
            for r in p["eth0"]["rules"].as_array_mut().unwrap() {
                r["source_ip"] = json!("");
            }
            state.set("/profile", p);
            return Some(Ok(Value::Null));
        }
        None
    });
    let message = firewall_step(&nas, &open);
    assert!(
        message.as_str().unwrap().contains("was not changed"),
        "{message}"
    );
    assert!(
        !labels(&nas.dsm.writes())
            .iter()
            .any(|l| l.ends_with("Apply start"))
    );
    assert_eq!(nas.get("/profile"), old);
}

#[test]
fn a_shut_out_computer_gets_the_old_firewall_back() {
    for was_on in [false, true] {
        let nas = FakeNas::weak(&[]);
        nas.set("/firewall/enable_firewall", json!(was_on));
        let old = nas.get("/profile");
        let tries = Cell::new(0);
        let shut = |_: &str, _: u16| {
            tries.set(tries.get() + 1);
            tries.get() > 3
        };
        let message = firewall_step(&nas, &shut);
        assert!(
            message.as_str().unwrap().contains("are active again"),
            "{message}"
        );
        assert_eq!(nas.get("/firewall/enable_firewall"), was_on);
        assert_eq!(nas.get("/profile"), old);
        if was_on {
            assert_eq!(nas.get("/active"), old);
        }
    }
    let nas = FakeNas::weak(&[]);
    let message = firewall_step(&nas, &|_, _| false);
    assert!(message.as_str().unwrap().contains("RESET"), "{message}");
}

#[test]
fn a_remote_session_is_not_cut_off() {
    let nas = FakeNas::weak(&[]);
    nas.set("/log", json!([log("203.0.113.9", "ops", true)]));
    let args = Args {
        only: vec![Change::Quickconnect, Change::Router],
        ..Args::default()
    };
    let o = run(&ctx(&nas), &args, &open).unwrap();
    assert_eq!(o.data["refused"].as_array().unwrap().len(), 3);
    assert!(nas.dsm.writes().is_empty());
}

#[test]
fn admin_is_only_disabled_when_somebody_else_can_administer() {
    let alone = |pointer: &str, v: Value| {
        let nas = FakeNas::weak(&[]);
        nas.set(pointer, v);
        let o = run(&ctx(&nas), &only(Change::Admin), &open).unwrap();
        assert_eq!(nas.get("/users/0/expired"), "normal");
        assert!(refused(&o, "no other enabled administrator"), "{}", o.text);
    };
    alone("/administrators", json!(["admin"]));
    alone("/users/1/expired", json!("now"));
    alone("/users/1/expired", json!("2020/1/1"));
    let nas = FakeNas::weak(&[]);
    run(&ctx(&nas), &only(Change::Admin), &open).unwrap();
    assert_eq!(nas.get("/users/0/expired"), "now");
}

#[test]
fn success_without_effect_is_a_failure() {
    for (api, method, change) in [
        ("SYNO.Core.FileServ.SMB", "set", Change::Smb1),
        ("SYNO.Core.Package.Control", "stop", Change::Packages),
        ("SYNO.Core.QuickConnect", "set", Change::Quickconnect),
        ("SYNO.Core.Security.AutoBlock", "set", Change::Autoblock),
        (
            "SYNO.Core.Security.AutoBlock.Rules",
            "create",
            Change::Autoblock,
        ),
        (
            "SYNO.Core.Share.Snapshot",
            "set_schedule",
            Change::Snapshots,
        ),
        ("SYNO.DisasterRecovery.Retention", "set", Change::Snapshots),
        (
            "SYNO.Core.Security.Firewall.Profile",
            "set",
            Change::Firewall,
        ),
    ] {
        let mut nas = FakeNas::weak(&[]);
        nas.dsm = nas.dsm.on(api, method, Value::Null);
        let o = run(&ctx(&nas), &only(change), &open).unwrap();
        let results = o.data["results"].as_array().unwrap();
        assert!(
            results.iter().any(|r| r["ok"] == false),
            "{api}: {}",
            o.text
        );
        assert_eq!(o.exit, 1);
    }
    let mut nas = FakeNas::weak(&[]);
    nas.dsm = nas.dsm.on(
        "SYNO.Core.PortForwarding.Rules",
        "save",
        json!({"task_id": "x"}),
    );
    assert_eq!(
        run(&ctx(&nas), &only(Change::Router), &open).unwrap().exit,
        1
    );
}

#[test]
fn a_lost_connection_stops_the_rest() {
    let mut nas = FakeNas::weak(&[]);
    let mut gone = false;
    nas.dsm = nas.dsm.handle(move |c| {
        gone |= c.api.ends_with("SMB") && c.method == "set";
        gone.then(|| Err(Error::Unreachable("timeout".into())))
    });
    let o = run(&ctx(&nas), &Args::default(), &open).unwrap();
    assert_eq!(o.exit, 1);
    let last = labels(&nas.dsm.writes()).pop();
    assert_eq!(last.as_deref(), Some("Core.FileServ.SMB set"));
    assert!(o.text.contains("not attempted"));
}
