use super::*;
use crate::commands::security::fake_nas::{FakeNas, ME, log, snapshot};
use crate::testing::{FakeRoot, dsm_error};
use serde_json::{Value, json};

fn closed(_: &str, _: u16) -> bool {
    false
}

fn audit(nas: &FakeNas) -> Vec<Item> {
    run(&nas.dsm.ctx(), &Options::default(), &closed).unwrap()
}

fn find<'a>(items: &'a [Item], id: &str) -> &'a Item {
    items
        .iter()
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("no item {id}"))
}

/// The status of `id` after one setting was changed on a healthy NAS.
fn after(pointer: &str, value: Value, id: &str) -> Status {
    let nas = FakeNas::healthy();
    nas.set(pointer, value);
    find(&audit(&nas), id).status
}

#[test]
fn a_healthy_nas_has_no_failures_and_is_only_read() {
    let nas = FakeNas::healthy();
    let items = audit(&nas);
    for i in &items {
        // No advisory from 2024 says anything about DSM 7.4.
        let expected = if i.id == "dsm-version" {
            Status::Warn
        } else {
            Status::Pass
        };
        assert_eq!(i.status, expected, "{i:?}");
    }
    assert!(nas.dsm.writes().is_empty());
}

#[test]
fn a_weak_nas() {
    let nas = FakeNas::weak(&["/docs/a.L0CK3D"]);
    let options = Options {
        scan: true,
        ..Options::default()
    };
    let items = run(&nas.dsm.ctx(), &options, &closed).unwrap();
    for id in [
        "package-PHP8.2",
        "quickconnect",
        "quickconnect-upnp",
        "router-rules",
        "auto-block",
        "smb1",
        "admin-account",
        "snapshots-docs",
        "ransomware",
    ] {
        assert_eq!(find(&items, id).status, Status::Fail, "{id}");
    }
    assert_eq!(find(&items, "firewall").status, Status::Warn);
    assert_eq!(find(&items, "automatic-updates").status, Status::Warn);
    assert!(has_fail(&items));
    assert!(nas.dsm.writes().is_empty());
}

#[test]
fn every_unreadable_part_is_skipped_with_a_reason() {
    for (api, method, id) in [
        ("SYNO.Core.System", "info", "dsm-version"),
        ("SYNO.Core.System", "info", "packages"),
        ("SYNO.Core.System", "info", "failed-sign-ins"),
        ("SYNO.Core.Upgrade.Setting", "get", "automatic-updates"),
        ("SYNO.Core.Package", "list", "packages"),
        ("SYNO.Core.Security.Firewall", "get", "firewall"),
        ("SYNO.Core.Security.Firewall.Profile", "get", "firewall"),
        ("SYNO.Core.Security.Firewall.Adapter", "list", "firewall"),
        ("SYNO.Core.QuickConnect", "get", "quickconnect"),
        ("SYNO.Core.QuickConnect.Upnp", "get", "quickconnect-upnp"),
        ("SYNO.Core.PortForwarding.Rules", "load", "router-rules"),
        ("SYNO.Core.SyslogClient.Log", "list", "external-sign-ins"),
        ("SYNO.Core.SyslogClient.Log", "list", "exploit-attempts"),
        ("SYNO.Core.Security.AutoBlock", "get", "auto-block"),
        ("SYNO.Core.FileServ.SMB", "get", "smb1"),
        ("SYNO.Core.User", "list", "admin-account"),
        ("SYNO.Core.Share.Snapshot", "list", "snapshots-docs"),
        ("SYNO.DisasterRecovery.Retention", "info", "snapshots-docs"),
    ] {
        let mut nas = FakeNas::healthy();
        nas.dsm = nas.dsm.fails(api, method, 105);
        let items = audit(&nas);
        let i = find(&items, id);
        assert_eq!(i.status, Status::Skip, "{api} {method}: {i:?}");
        assert!(i.found.contains("105"), "{i:?}");
        // The rest of the report is still there.
        assert!(items.iter().filter(|i| i.status == Status::Pass).count() > 5);
        // An empty answer is not good news either. (Without an active lock it does not matter
        // whether the model supports one.)
        if method == "info" && api.ends_with("Retention") {
            continue;
        }
        let mut nas = FakeNas::healthy();
        nas.dsm = nas.dsm.on(api, method, Value::Null);
        assert_ne!(
            find(&audit(&nas), id).status,
            Status::Pass,
            "{api} {method}"
        );
    }
}

#[test]
fn without_a_session_there_is_no_report() {
    let nas = FakeNas::healthy();
    let dsm = nas
        .dsm
        .handle(|_| Some(Err(Error::Unreachable("timeout".into()))));
    assert!(run(&dsm.ctx(), &Options::default(), &closed).is_err());
    let mut ctx = FakeNas::healthy().dsm.ctx();
    ctx.config.nas.allowed_networks = vec!["home".into()];
    assert_eq!(
        run(&ctx, &Options::default(), &closed)
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn dsm_and_packages() {
    use Status::*;
    let dsm = |v: &str| after("/version", json!(v), "dsm-version");
    assert_eq!(dsm("DSM 7.4.1-90080 Update 1"), Fail);
    assert_eq!(dsm("DSM 7.5-99999"), Warn);
    assert_eq!(dsm("BSM 1"), Skip);
    let php = |status: &str, version: &str| {
        after(
            "/packages",
            json!([{"id": "PHP8.2", "version": version, "additional": {"status": status}}]),
            "package-PHP8.2",
        )
    };
    assert_eq!(php("running", "8.2.35-0171"), Fail);
    assert_eq!(php("stop", "8.2.35-0171"), Warn);
    assert_eq!(php("installing", "8.2.35-0171"), Fail);
    assert_eq!(php("running", "?"), Warn);
}

#[test]
fn firewall_off_is_worse_with_a_public_address() {
    let nas = FakeNas::healthy();
    nas.set("/firewall/enable_firewall", json!(false));
    assert_eq!(find(&audit(&nas), "firewall").status, Status::Warn);
    nas.set("/interfaces/0/ip", json!("203.0.113.9"));
    assert_eq!(find(&audit(&nas), "firewall").status, Status::Fail);
    assert_eq!(
        after("/profile/eth0/policy", json!("allow"), "firewall"),
        Status::Warn
    );
}

#[test]
fn smb1_matters_less_while_smb_is_off() {
    let smb = |on, min: i32| {
        after(
            "/smb",
            json!({"enable_samba": on, "smb_min_protocol": min}),
            "smb1",
        )
    };
    assert_eq!(smb(true, 0), Status::Fail);
    assert_eq!(smb(false, 0), Status::Warn);
    assert_eq!(smb(true, 9), Status::Skip);
}

#[test]
fn sign_ins() {
    let status = |items: Value, id: &str| after("/log", items, id);
    let outside = json!([log("203.0.113.9", "ops", true)]);
    assert_eq!(status(outside, "external-sign-ins"), Status::Fail);
    assert_eq!(status(json!([]), "external-sign-ins"), Status::Skip);
    let failed = |n| Value::Array(vec![log("203.0.113.9", "x", false); n]);
    assert_eq!(status(failed(20), "failed-sign-ins"), Status::Pass);
    assert_eq!(status(failed(21), "failed-sign-ins"), Status::Warn);
    let attack = json!([log(
        "203.0.113.9",
        "x PLUGIN_VALUE_END LD_PRELOAD=/x",
        false
    )]);
    assert_eq!(status(attack, "exploit-attempts"), Status::Warn);
}

#[test]
fn snapshots() {
    let nas = FakeNas::healthy();
    nas.set("/shares/docs/snapshots", json!([snapshot(27)]));
    nas.set("/shares/homes/worm_lock_enable", json!(true));
    let items = audit(&nas);
    assert!(find(&items, "snapshots-docs").found.contains("27"));
    assert!(has_fail(&items));
    assert!(
        find(&items, "snapshots-homes")
            .found
            .contains("does not support")
    );
    nas.set("/worm", json!(true));
    assert_eq!(find(&audit(&nas), "snapshots-homes").status, Status::Pass);
    nas.set("/shares/docs/snapshots", json!([]));
    assert_eq!(find(&audit(&nas), "snapshots-docs").status, Status::Fail);
    let fresh = Options {
        fresh_schedules: vec!["docs".into()],
        ..Options::default()
    };
    let items = run(&nas.dsm.ctx(), &fresh, &closed).unwrap();
    assert_eq!(find(&items, "snapshots-docs").status, Status::Warn);
}

#[test]
fn probing_from_inside_proves_nothing_good() {
    let nas = FakeNas::healthy();
    let mut ctx = nas.dsm.ctx();
    let options = Options {
        probe: true,
        ..Options::default()
    };
    let probe =
        |ctx: &Ctx, c: Connect| find(&run(ctx, &options, c).unwrap(), "public-ports").clone();
    assert_eq!(probe(&ctx, &closed).status, Status::Skip);
    ctx.config.nas.public_ip = "198.51.100.1".into();
    let open = probe(&ctx, &|h, p| h == "198.51.100.1" && p == 445);
    assert_eq!(open.status, Status::Fail);
    assert!(open.found.contains("445 (SMB)"));
    // The test session's origin is outside every private range.
    assert_eq!(probe(&ctx, &closed).status, Status::Pass);
}

#[test]
fn a_failing_root_script_skips_the_deep_checks() {
    let nas = FakeNas::healthy();
    let mut ctx = nas.dsm.ctx();
    let options = Options {
        deep: true,
        ..Options::default()
    };
    ctx.root = Box::new(FakeRoot::new(|_| Err(Error::failed("no Task Scheduler"))));
    let items = run(&ctx, &options, &closed).unwrap();
    assert_eq!(find(&items, "deep").status, Status::Skip);
}

#[test]
fn text_from_the_nas_is_escaped() {
    let nas = FakeNas::healthy();
    nas.set(
        "/log",
        json!([
            log("203.0.113.9", "a\nFAIL x\u{1b}[2J", true),
            log(ME, "ops", true)
        ]),
    );
    let text = render(&audit(&nas));
    assert!(!text.contains('\u{1b}') && !text.contains("\nFAIL x"));
    let e = dsm_error(&crate::dsm::Call::read("A", "b"), 105);
    assert_eq!(Item::skip("x", e).status, Status::Skip);
}
