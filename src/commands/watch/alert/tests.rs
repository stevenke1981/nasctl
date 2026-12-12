use super::*;
use crate::testing::FakeDsm;
use serde_json::{Value, json};
use std::path::Path;

pub(super) const T0: i64 = 1_800_000_000;

pub(super) fn args() -> Args {
    Args {
        since: None,
        failed_threshold: 20,
        window: 60,
        no_update: false,
        push: false,
    }
}

pub(super) fn healthy() -> FakeDsm {
    healthy_at(T0)
}

/// Healthy at `now` (this computer's clock): the NAS has been up since the same moment in
/// every run, so that a restart is only there when a test makes one.
pub(super) fn healthy_at(now: i64) -> FakeDsm {
    let up = 100 * 3600 + (now - T0);
    with_nas(
        &["Drive 1"],
        &up.to_string(),
        "2026-12-13 10:00:00",
        10,
        "[]",
    )
}

/// A NAS that has nothing to report. `items` is the sign-in log as JSON.
pub(super) fn with_nas(
    disks: &[&str],
    uptime: &str,
    time: &str,
    cycles: u64,
    items: &str,
) -> FakeDsm {
    let disk_list: Vec<Value> = disks
        .iter()
        .enumerate()
        .map(|(i, n)| {
            json!({"id": format!("sata{}", i + 1), "longName": n, "status": "normal",
                   "smart_status": "normal", "device": format!("/dev/sata{}", i + 1)})
        })
        .collect();
    let log: Value = serde_json::from_str(items).unwrap();
    let total = log.as_array().map_or(0, Vec::len);
    FakeDsm::new()
        .on(
            "SYNO.Core.System",
            "info",
            json!({"firmware_ver": "DSM 7.2.1-69057 Update 14", "up_time": uptime, "time": time}),
        )
        .on(
            "SYNO.Core.Security.Firewall",
            "get",
            json!({"enable_firewall": true}),
        )
        .on(
            "SYNO.Core.Upgrade.Server",
            "check",
            json!({"update": {"available": false}}),
        )
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            json!({"storagePools": [{"id": "pool_1", "status": "normal"}],
                   "volumes": [{"id": "volume_1", "status": "normal"}], "disks": disk_list}),
        )
        .on(
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            json!({"enable": false}),
        )
        .on(
            "SYNO.Core.SyslogClient.Log",
            "list",
            json!({"items": log, "total": total}),
        )
        .on(
            "SYNO.Storage.CGI.Smart",
            "get_smart_info",
            json!({"smart": [{"name": "Power_Cycle_Count", "raw": cycles.to_string()}]}),
        )
}

pub(super) fn signin(time: &str, line: &str) -> Value {
    json!({"time": time, "descr": line})
}

pub(super) fn ok_line(user: &str, ip: &str) -> String {
    format!("User [{user}] from [{ip}] signed in to [DSM] successfully via [password].")
}

pub(super) fn failed_line(ip: &str) -> String {
    format!(
        "User [root] from [{ip}] failed to sign in to [DSM] via [password] due to authorization failure."
    )
}

pub(super) fn run_at(
    dsm: &FakeDsm,
    dir: &Path,
    now: i64,
    a: &Args,
    tweak: impl FnOnce(&mut Ctx),
) -> Outcome {
    let mut ctx = dsm.ctx();
    ctx.config.nas.origins = vec!["https://192.0.2.10:5001".into()];
    tweak(&mut ctx);
    let env = Env {
        state_dir: dir.to_path_buf(),
        now,
        sender: None,
    };
    let o = run_with(&ctx, a, &env).unwrap();
    assert!(dsm.writes().is_empty(), "alert must not write to the NAS");
    o
}

pub(super) fn run_plain(dsm: &FakeDsm, dir: &Path, now: i64) -> Outcome {
    run_at(dsm, dir, now, &args(), |_| {})
}

pub(super) fn findings(o: &Outcome) -> Vec<Value> {
    o.data["findings"].as_array().unwrap().clone()
}

pub(super) fn codes(o: &Outcome) -> Vec<String> {
    findings(o)
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_string())
        .collect()
}

/// Findings of everything but snapshots: `model::snapshots` belongs to another package.
pub(super) fn without_snapshots(o: &Outcome) -> Vec<Value> {
    findings(o)
        .into_iter()
        .filter(|f| !f["code"].as_str().unwrap().starts_with("snapshot"))
        .collect()
}

pub(super) fn find(o: &Outcome, code: &str) -> Value {
    findings(o)
        .into_iter()
        .find(|f| f["code"] == code)
        .unwrap_or_else(|| panic!("no {code} in {:?}", codes(o)))
}

#[test]
fn a_healthy_nas_reports_nothing_and_writes_the_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let dsm = healthy();
    let o = run_plain(&dsm, dir.path(), T0);
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    assert_eq!(o.data["first_run"], true);
    assert_eq!(o.data["state"]["written"], true);
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "state file only, lock removed"
    );
    let o = run_plain(&healthy_at(T0 + 600), dir.path(), T0 + 600);
    assert_eq!(o.data["first_run"], false);
    assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    assert!(
        dsm.calls()
            .iter()
            .all(|c| c.effect == crate::dsm::Effect::Read)
    );
}

fn storage(pool: &str, volume: &str, disk: &str, smart: &str) -> Value {
    json!({"storagePools": [{"id": "pool_1", "status": pool}],
           "volumes": [{"id": "volume_1", "status": volume}],
           "disks": [{"id": "sata1", "longName": "Drive 1", "status": disk, "smart_status": smart,
                      "device": "/dev/sata1"}]})
}

fn failed_items(inside: usize, outside: usize) -> String {
    let mut items = Vec::new();
    for _ in 0..inside {
        items.push(signin("2026/12/13 09:30:00", &failed_line("203.0.113.9")));
    }
    for _ in 0..outside {
        items.push(signin("2026/12/13 08:00:00", &failed_line("203.0.113.9")));
    }
    serde_json::to_string(&items).unwrap()
}

#[test]
fn every_condition_is_found() {
    type Tweak = Box<dyn Fn(FakeDsm) -> FakeDsm>;
    let on = |api: &'static str, method: &'static str, v: Value| -> Tweak {
        Box::new(move |d: FakeDsm| d.on(api, method, v.clone()))
    };
    let cases: Vec<(&str, Tweak, &str, &str)> = vec![
        (
            "firewall",
            on(
                "SYNO.Core.Security.Firewall",
                "get",
                json!({"enable_firewall": false}),
            ),
            "firewall_off",
            "warning",
        ),
        (
            "firewall as text",
            on(
                "SYNO.Core.Security.Firewall",
                "get",
                json!({"enable_firewall": "false"}),
            ),
            "firewall_off",
            "warning",
        ),
        (
            "update",
            on(
                "SYNO.Core.Upgrade.Server",
                "check",
                json!({"update": {"available": true, "version": "7.2.2"}}),
            ),
            "dsm_update_available",
            "warning",
        ),
        (
            "crashed disk",
            on(
                "SYNO.Storage.CGI.Storage",
                "load_info",
                storage("normal", "normal", "crashed", "normal"),
            ),
            "disk_not_normal",
            "critical",
        ),
        (
            "new disk",
            on(
                "SYNO.Storage.CGI.Storage",
                "load_info",
                storage("normal", "normal", "not_initialized", "normal"),
            ),
            "disk_not_normal",
            "warning",
        ),
        (
            "smart",
            on(
                "SYNO.Storage.CGI.Storage",
                "load_info",
                storage("normal", "normal", "normal", "abnormal"),
            ),
            "disk_smart",
            "warning",
        ),
        (
            "degraded pool",
            on(
                "SYNO.Storage.CGI.Storage",
                "load_info",
                storage("degraded", "normal", "normal", "normal"),
            ),
            "pool_not_normal",
            "critical",
        ),
        (
            "crashed volume",
            on(
                "SYNO.Storage.CGI.Storage",
                "load_info",
                storage("normal", "crashed", "normal", "normal"),
            ),
            "volume_not_normal",
            "critical",
        ),
        (
            "ups battery",
            on(
                "SYNO.Core.ExternalDevice.UPS",
                "get",
                json!({"enable": true, "status": "OB DISCHRG"}),
            ),
            "ups_on_battery",
            "warning",
        ),
        (
            "ups low",
            on(
                "SYNO.Core.ExternalDevice.UPS",
                "get",
                json!({"enable": true, "status": "OB LB"}),
            ),
            "ups_low_battery",
            "critical",
        ),
        (
            "failed sign-ins",
            on(
                "SYNO.Core.SyslogClient.Log",
                "list",
                json!({"items": serde_json::from_str::<Value>(&failed_items(21, 50)).unwrap(), "total": 71}),
            ),
            "failed_signins",
            "warning",
        ),
    ];
    for (name, tweak, code, level) in cases {
        let dir = tempfile::tempdir().unwrap();
        let o = run_plain(&tweak(healthy()), dir.path(), T0);
        let f = find(&o, code);
        assert_eq!(f["level"], level, "{name}");
        assert_eq!(f["kind"], "condition", "{name}");
        assert_eq!(o.exit, 1, "{name}");
    }
}

#[test]
fn quiet_cases_stay_quiet() {
    let dir = tempfile::tempdir().unwrap();
    // 20 failures is the limit, not above it; the old ones are outside the window.
    let log = json!({"items": serde_json::from_str::<Value>(&failed_items(20, 500)).unwrap(), "total": 520});
    for dsm in [
        healthy().on("SYNO.Core.SyslogClient.Log", "list", log),
        healthy().on(
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            json!({"enable": true, "status": "OL CHRG"}),
        ),
        healthy().fails("SYNO.Core.ExternalDevice.UPS", "get", 102),
    ] {
        let o = run_plain(&dsm, dir.path(), T0);
        assert_eq!(without_snapshots(&o), Vec::<Value>::new());
    }
}

#[test]
fn what_cannot_be_read_is_never_fine() {
    let cases: Vec<(&str, &str, &str)> = vec![
        ("SYNO.Core.Security.Firewall", "get", "firewall_unreadable"),
        ("SYNO.Core.Upgrade.Server", "check", "dsm_update_unreadable"),
        (
            "SYNO.Storage.CGI.Storage",
            "load_info",
            "storage_unreadable",
        ),
        ("SYNO.Core.ExternalDevice.UPS", "get", "ups_unreadable"),
        (
            "SYNO.Core.SyslogClient.Log",
            "list",
            "signin_log_unreadable",
        ),
        ("SYNO.Core.System", "info", "dsm_version_unreadable"),
        (
            "SYNO.Storage.CGI.Smart",
            "get_smart_info",
            "smart_unreadable",
        ),
    ];
    for (api, method, code) in cases {
        let dir = tempfile::tempdir().unwrap();
        let dsm = healthy().fails(api, method, 105);
        let o = run_plain(&dsm, dir.path(), T0);
        assert!(
            codes(&o).contains(&code.to_string()),
            "{api}: {:?}",
            codes(&o)
        );
        assert_eq!(o.exit, 1, "{api}");
        assert!(
            find(&o, code)["message"].as_str().unwrap().contains("105"),
            "{api}"
        );
    }
    // Answers of the wrong shape: DSM said `success` and sent nothing useful.
    let shapes: Vec<(&str, &str, Value, &str)> = vec![
        (
            "SYNO.Core.Security.Firewall",
            "get",
            json!({}),
            "firewall_unreadable",
        ),
        (
            "SYNO.Core.Security.Firewall",
            "get",
            Value::Null,
            "firewall_unreadable",
        ),
        (
            "SYNO.Core.Upgrade.Server",
            "check",
            json!({}),
            "dsm_update_unreadable",
        ),
        (
            "SYNO.Storage.CGI.Storage",
            "load_info",
            json!({}),
            "storage_unreadable",
        ),
        (
            "SYNO.Storage.CGI.Storage",
            "load_info",
            storage("", "normal", "normal", "normal"),
            "pool_unreadable",
        ),
        (
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            json!({"enable": true}),
            "ups_unreadable",
        ),
        (
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            json!({"enable": true, "status": "???"}),
            "ups_unreadable",
        ),
        (
            "SYNO.Core.System",
            "info",
            json!({"firmware_ver": "soon", "time": "2026-12-13 10:00:00", "up_time": "1"}),
            "dsm_version_unreadable",
        ),
        (
            "SYNO.Core.System",
            "info",
            json!({"firmware_ver": "DSM 7.2.1-69057", "time": "x", "up_time": "1"}),
            "clock_unreadable",
        ),
        (
            "SYNO.Core.System",
            "info",
            json!({"firmware_ver": "DSM 7.2.1-69057", "time": "2026-12-13 10:00:00"}),
            "uptime_unreadable",
        ),
        (
            "SYNO.Storage.CGI.Smart",
            "get_smart_info",
            json!({"smart": []}),
            "smart_unreadable",
        ),
    ];
    for (api, method, answer, code) in shapes {
        let dir = tempfile::tempdir().unwrap();
        let o = run_plain(&healthy().on(api, method, answer.clone()), dir.path(), T0);
        assert!(
            codes(&o).contains(&code.to_string()),
            "{api} {answer}: {:?}",
            codes(&o)
        );
        assert_eq!(o.exit, 1, "{api}");
    }
}

#[test]
fn an_unreadable_part_does_not_hide_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let dsm = healthy()
        .on(
            "SYNO.Core.Security.Firewall",
            "get",
            json!({"enable_firewall": false}),
        )
        .fails("SYNO.Storage.CGI.Storage", "load_info", 105);
    let o = run_plain(&dsm, dir.path(), T0);
    let c = codes(&o);
    assert!(
        c.contains(&"firewall_off".to_string()) && c.contains(&"storage_unreadable".to_string()),
        "{c:?}"
    );
}
