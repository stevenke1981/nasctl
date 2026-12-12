use super::*;
use crate::commands::inspect::finding::Level;
use crate::testing::FakeDsm;
use serde_json::{Value, json};

fn healthy_storage() -> Value {
    json!({
        "storagePools": [{"id": "pool_1", "status": "normal", "device_type": "raid_1", "raids": [{
            "raidPath": "/dev/md2", "designedDiskCount": 2, "normalDevCount": 2, "devices": [
                {"id": "sata1", "slot": 0, "status": "normal"},
                {"id": "sata2", "slot": 1, "status": "normal"}]}]}],
        "volumes": [{"id": "volume_1", "status": "normal", "pool_path": "pool_1",
                     "size": {"total": "1000000000000", "used": "200000000000"}}],
        "disks": [
            {"id": "sata1", "longName": "Drive 1", "model": "WD40", "status": "normal",
             "smart_status": "normal", "temp": 33, "unc": 0, "used_by": "pool_1"},
            {"id": "sata2", "longName": "Drive 2", "model": "WD40", "status": "normal",
             "smart_status": "normal", "temp": 35, "unc": 0, "used_by": "pool_1"}],
    })
}

fn utilization() -> Value {
    json!({"cpu": {"user_load": 3, "system_load": 2, "other_load": 0, "1min_load": 40,
                   "5min_load": 30, "15min_load": 20},
           "memory": {"total_real": 4000000, "avail_real": 1000000, "cached": 1000000, "buffer": 100000,
                      "total_swap": 2000000, "avail_swap": 2000000}})
}

fn healthy() -> FakeDsm {
    FakeDsm::new()
        .on("SYNO.Storage.CGI.Storage", "load_info", healthy_storage())
        .on(
            "SYNO.Core.ExternalDevice.UPS",
            "get",
            json!({"enable": true, "status": "online", "battery_charge": 100}),
        )
        .on(
            "SYNO.Core.Hardware.BeepControl",
            "get",
            json!({"beeping": false}),
        )
        .on("SYNO.Core.System.Utilization", "get", utilization())
}

fn find<'a>(o: &'a Outcome, area: &str, subject: &str) -> &'a Value {
    o.data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["area"] == area && f["subject"].as_str().unwrap().starts_with(subject))
        .unwrap_or_else(|| panic!("no finding {area} {subject}: {}", o.text))
}

#[test]
fn a_healthy_nas_exits_0_and_only_reads() {
    let d = healthy();
    let o = run(&d.ctx(), &Args {}).unwrap();
    assert_eq!(o.exit, 0, "{}", o.text);
    assert_eq!(o.data["level"], "note", "memory is only ever a lower bound");
    assert!(d.writes().is_empty());
    assert_eq!(find(&o, "pool", "pool_1")["level"], "ok");
}

#[test]
fn a_disk_with_bad_sectors_in_a_normal_pool_is_flagged() {
    let mut st = healthy_storage();
    st["disks"][1]["unc"] = json!(24);
    let o = run(
        &healthy()
            .on("SYNO.Storage.CGI.Storage", "load_info", st)
            .ctx(),
        &Args {},
    )
    .unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(find(&o, "disk", "Drive 2")["level"], "warning");
    assert_eq!(find(&o, "pool", "pool_1")["level"], "warning");
    // Problems come first in the text.
    let first = o.text.lines().nth(3).unwrap();
    assert!(first.starts_with("WARNING"), "{}", o.text);
}

#[test]
fn a_crashed_volume_and_a_crash_beep_are_failures() {
    let mut st = healthy_storage();
    st["volumes"][0]["status"] = json!("crashed");
    let d = healthy()
        .on("SYNO.Storage.CGI.Storage", "load_info", st)
        .on(
            "SYNO.Core.Hardware.BeepControl",
            "get",
            json!({"beeping": true, "reason": "volume_crash"}),
        );
    let o = run(&d.ctx(), &Args {}).unwrap();
    assert_eq!(o.data["level"], "failure");
    assert!(o.text.starts_with("PROBLEM"));
    assert_eq!(find(&o, "volume", "volume_1")["level"], "failure");
    assert_eq!(find(&o, "beep", "buzzer")["level"], "failure");
}

#[test]
fn a_full_volume_is_a_warning_then_a_failure() {
    let mut st = healthy_storage();
    st["volumes"][0]["size"]["used"] = json!("920000000000");
    let o = run(
        &healthy()
            .on("SYNO.Storage.CGI.Storage", "load_info", st.clone())
            .ctx(),
        &Args {},
    )
    .unwrap();
    assert_eq!(find(&o, "volume", "volume_1")["level"], "warning");
    st["volumes"][0]["size"]["used"] = json!("970000000000");
    let o = run(
        &healthy()
            .on("SYNO.Storage.CGI.Storage", "load_info", st)
            .ctx(),
        &Args {},
    )
    .unwrap();
    assert_eq!(find(&o, "volume", "volume_1")["level"], "failure");
}

#[test]
fn a_part_that_cannot_be_read_is_shown_and_the_rest_is_kept() {
    let d = healthy().fails("SYNO.Storage.CGI.Storage", "load_info", 105);
    let o = run(&d.ctx(), &Args {}).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["level"], "unreadable");
    assert!(o.text.starts_with("UNKNOWN"), "{}", o.text);
    assert_eq!(find(&o, "storage", "pools")["level"], "unreadable");
    assert!(
        find(&o, "storage", "pools")["detail"]
            .as_str()
            .unwrap()
            .contains("insufficient privilege")
    );
    assert_eq!(find(&o, "cpu", "CPU")["level"], "ok");
}

#[test]
fn nothing_answering_is_never_a_clean_report() {
    let o = run(&FakeDsm::new().ctx(), &Args {}).unwrap();
    assert_eq!(o.exit, 1);
    for f in o.data["findings"].as_array().unwrap() {
        assert_ne!(f["level"], "ok", "{f}");
    }
    assert_ne!(worst(&[]), Level::Ok);
}

#[test]
fn ups_states() {
    let f = |v: Value| parts::ups(Ok(v)).level;
    assert_eq!(f(json!({"enable": false})), Level::Note);
    assert_eq!(f(json!({"enable": true, "status": "OL"})), Level::Ok);
    assert_eq!(
        f(json!({"enable": true, "status": "on_battery"})),
        Level::Warning
    );
    assert_eq!(
        f(json!({"enable": true, "status": "low_battery"})),
        Level::Failure
    );
    // On line and charging is fine.
    assert_eq!(f(json!({"enable": true, "status": "OL CHRG"})), Level::Ok);
    assert_eq!(
        f(json!({"enable": true, "status": "OB DISCHRG"})),
        Level::Warning
    );
    assert_eq!(
        f(json!({"enable": true, "status": "OB LB"})),
        Level::Failure
    );
    assert_eq!(f(json!({"enable": true, "status": "???"})), Level::Warning);
    assert_eq!(f(json!({"enable": true})), Level::Unreadable);
    assert_eq!(f(json!({"status": "online"})), Level::Unreadable);
    assert_eq!(
        f(json!({"enable": true, "status": "online", "battery_charge": 20})),
        Level::Warning
    );
    assert_eq!(
        parts::ups(Err(crate::error::Error::failed("x"))).level,
        Level::Unreadable
    );
}

#[test]
fn memory_pressure_and_swap_are_noticed() {
    let u = Utilization::parse(
        &json!({"cpu": {"user_load": 95, "system_load": 3, "other_load": 0},
        "memory": {"total_real": 1000, "avail_real": 10, "cached": 20, "buffer": 10,
                   "total_swap": 1000, "avail_swap": 100}}),
    );
    let f = parts::resources(Ok(u));
    let level = |a: &str, s: &str| {
        f.iter()
            .find(|x| x.area == a && x.subject == s)
            .unwrap()
            .level
    };
    assert_eq!(level("cpu", "CPU"), Level::Warning);
    assert_eq!(level("memory", "memory"), Level::Warning);
    assert_eq!(level("memory", "swap"), Level::Warning);
}
