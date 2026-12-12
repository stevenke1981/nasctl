use super::*;
use crate::dsm::Effect;
use crate::testing::{FakeDsm, dsm_error};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type Pkgs = Arc<Mutex<Vec<(String, String, bool)>>>;

/// A package center that really changes: id, status, startable.
fn center(initial: &[(&str, &str, bool)], obey: bool) -> (FakeDsm, Pkgs) {
    let state: Pkgs = Arc::new(Mutex::new(
        initial
            .iter()
            .map(|(a, b, c)| (a.to_string(), b.to_string(), *c))
            .collect(),
    ));
    let s = state.clone();
    let d = FakeDsm::new().handle(move |c| {
        let mut st = s.lock().unwrap();
        let id = c
            .params
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match (c.api.as_str(), c.method.as_str()) {
            ("SYNO.Core.Package", "list") => {
                Some(Ok(json!({"packages": st.iter().map(|(i, s, st)|
                json!({"id": i, "name": i, "version": "1.0",
                       "additional": {"status": s, "startable": st}})).collect::<Vec<_>>()})))
            }
            ("SYNO.Core.Package.Control", m) => {
                if obey {
                    st.iter_mut().filter(|p| p.0 == id).for_each(|p| {
                        p.1 = if m == "start" {
                            "running".into()
                        } else {
                            "stop".into()
                        }
                    });
                }
                Some(Ok(Value::Null))
            }
            ("SYNO.Core.Package.Installation", "install") => {
                let name = c.params["name"].as_str().unwrap().to_string();
                if obey {
                    st.push((name, "running".into(), true));
                }
                Some(Ok(json!({"taskid": "x"})))
            }
            ("SYNO.Core.Package.Installation", "status") => Some(Ok(json!({"finished": true}))),
            ("SYNO.Core.Package.Uninstallation", "uninstall") => {
                if obey {
                    st.retain(|p| p.0 != id);
                }
                Some(Ok(Value::Null))
            }
            _ => None,
        }
    });
    (d, state)
}

fn yes(d: &FakeDsm) -> Ctx {
    let mut c = d.ctx();
    c.yes = true;
    c
}

fn volumes(paths: &[&str]) -> Value {
    json!({"volumes": paths.iter().enumerate().map(|(i, p)|
        json!({"id": format!("volume_{}", i + 1), "status": "normal", "vol_path": p})).collect::<Vec<_>>()})
}

#[test]
fn start_sends_one_write_and_reports_what_it_reads_back() {
    let (d, _) = center(&[("Docker", "stop", true)], true);
    let o = start(&d.ctx(), "Docker").unwrap();
    let w = d.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(
        (w[0].api.as_str(), w[0].method.as_str()),
        ("SYNO.Core.Package.Control", "start")
    );
    assert_eq!(w[0].params["id"], "Docker");
    assert_eq!(o.data["status"], "running");
    let o = start(&d.ctx(), "docker").unwrap();
    assert_eq!(o.data["changed"], false);
    assert_eq!(d.writes().len(), 1, "already running: nothing sent");
}

#[test]
fn a_start_that_does_not_happen_is_a_failure() {
    let (d, _) = center(&[("Docker", "stop", true)], false);
    let e = start(&d.ctx(), "Docker").unwrap_err();
    assert!(e.to_string().contains("afterwards"), "{e}");
}

#[test]
fn stop_asks_first_and_refuses_what_belongs_to_dsm() {
    let (d, _) = center(
        &[
            ("Docker", "running", true),
            ("DSMCore", "running", false),
            ("Odd", "running", true),
        ],
        true,
    );
    let e = stop(&d.ctx(), "Docker").unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(d.writes().is_empty(), "no write without confirmation");
    assert!(
        stop(&yes(&d), "DSMCore")
            .unwrap_err()
            .to_string()
            .contains("part of DSM")
    );
    assert!(d.writes().is_empty());
    let o = stop(&yes(&d), "Docker").unwrap();
    assert_eq!(o.data["status"], "stop");
    assert_eq!(d.writes().len(), 1);
    assert_eq!(d.writes()[0].method, "stop");
}

#[test]
fn stop_refuses_when_dsm_does_not_say_it_may() {
    let d = FakeDsm::new().on(
        "SYNO.Core.Package",
        "list",
        json!({"packages": [{"id": "X", "additional": {"status": "running"}}]}),
    );
    assert!(stop(&yes(&d), "X").is_err());
    assert!(d.writes().is_empty());
}

#[test]
fn install_uses_the_only_volume_and_checks_the_list_afterwards() {
    let (d, state) = center(&[], true);
    let d = d
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1"]),
        )
        .handle(|c| (c.api == "SYNO.Core.Package.Setting.Volume").then(|| Err(dsm_error(c, 4501))));
    let o = install::install(&d.ctx(), "Docker", None).unwrap();
    let w = d.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].params["volume_path"], "/volume1");
    assert_eq!(w[0].params["name"], "Docker");
    assert_eq!(w[0].params["blqinst"], true);
    assert_eq!(w[0].params["installrunpackage"], true);
    assert_eq!(o.exit, 0);
    assert_eq!(state.lock().unwrap().len(), 1);
    let status = d
        .calls()
        .into_iter()
        .find(|c| c.method == "status")
        .unwrap();
    assert_eq!(status.params["task_id"], "@SYNOPKG_DOWNLOAD_Docker");
    assert_eq!(status.effect, Effect::Read);
    // Installing again is refused before anything is sent.
    assert!(install::install(&d.ctx(), "Docker", None).is_err());
    assert_eq!(d.writes().len(), 1);
}

#[test]
fn install_with_several_volumes_and_no_default_asks_for_one() {
    let (d, _) = center(&[], true);
    let d = d
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1", "/volume2"]),
        )
        .handle(|c| (c.api == "SYNO.Core.Package.Setting.Volume").then(|| Err(dsm_error(c, 4501))));
    let e = install::install(&d.ctx(), "Docker", None).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(d.writes().is_empty());
    install::install(&d.ctx(), "Docker", Some("volume2")).unwrap();
    assert_eq!(d.writes()[0].params["volume_path"], "/volume2");
    assert_eq!(
        install::install(&d.ctx(), "X", Some("/nowhere"))
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn install_uses_the_default_volume_and_stops_at_4502() {
    let (d, _) = center(&[], true);
    let d = d
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1", "/volume2"]),
        )
        .on(
            "SYNO.Core.Package.Setting.Volume",
            "get",
            json!({"default_vol": "/volume2"}),
        );
    install::install(&d.ctx(), "Docker", None).unwrap();
    assert_eq!(d.writes()[0].params["volume_path"], "/volume2");
    let d = d
        .handle(|c| (c.api == "SYNO.Core.Package.Setting.Volume").then(|| Err(dsm_error(c, 4502))));
    let e = install::install(&d.ctx(), "Other", None).unwrap_err();
    assert!(e.to_string().contains("--volume"), "{e}");
    assert_eq!(d.writes().len(), 1);
}

#[test]
fn an_install_that_fails_or_does_not_show_up_is_reported_so() {
    let (d, _) = center(&[], true);
    let d = d
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1"]),
        )
        .on(
            "SYNO.Core.Package.Setting.Volume",
            "get",
            json!({"default_vol": "/volume1"}),
        )
        .on(
            "SYNO.Core.Package.Installation",
            "status",
            json!({"finished": false, "error": {"code": 4506}}),
        );
    let e = install::install(&d.ctx(), "Docker", None).unwrap_err();
    assert!(e.to_string().contains("4506"), "{e}");

    let (d, _) = center(&[], false);
    let d = d
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1"]),
        )
        .on(
            "SYNO.Core.Package.Setting.Volume",
            "get",
            json!({"default_vol": "/volume1"}),
        );
    let e = install::install(&d.ctx(), "Docker", None).unwrap_err();
    assert!(e.to_string().contains("not in the package list"), "{e}");
}

fn uninstall_page() -> Value {
    json!({"packages": [{"id": "Docker", "additional": {"uninstall_pages": {"items": [
        {"key": "remove_data", "type": "checkbox", "desc": "Delete all containers and images"},
        {"key": "send_report", "type": "checkbox", "desc": "Send a report", "default": true}]}}}]})
}

#[test]
fn uninstall_keeps_data_by_default_and_sends_options_as_a_json_string() {
    let (d, state) = center(&[("Docker", "running", true)], true);
    let d = d.on("SYNO.Core.Package", "get", uninstall_page());
    let e = uninstall::uninstall(&d.ctx(), "Docker", false).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(d.writes().is_empty(), "no write without confirmation");
    uninstall::uninstall(&yes(&d), "Docker", false).unwrap();
    let w = d.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].params["id"], "Docker");
    let extra: Value = serde_json::from_str(w[0].params["extra_values"].as_str().unwrap()).unwrap();
    assert_eq!(extra, json!({"remove_data": false, "send_report": true}));
    assert!(state.lock().unwrap().is_empty());
}

#[test]
fn removing_data_names_what_is_deleted_and_needs_a_recognized_option() {
    let (d, _) = center(&[("Docker", "running", true)], true);
    let d = d.on("SYNO.Core.Package", "get", uninstall_page());
    uninstall::uninstall(&yes(&d), "Docker", true).unwrap();
    let extra: Value =
        serde_json::from_str(d.writes()[0].params["extra_values"].as_str().unwrap()).unwrap();
    assert_eq!(extra["remove_data"], true);
    assert_eq!(
        extra["send_report"], true,
        "an option about something else keeps its default"
    );

    let (d, _) = center(&[("Docker", "running", true)], true);
    let d = d.on("SYNO.Core.Package", "get", json!({"packages": []}));
    let e = uninstall::uninstall(&yes(&d), "Docker", true).unwrap_err();
    assert!(e.to_string().contains("nothing was changed"), "{e}");
    assert!(d.writes().is_empty());
}

#[test]
fn uninstall_that_leaves_the_package_is_a_failure_and_dsm_parts_are_refused() {
    let (d, _) = center(
        &[("Docker", "running", true), ("Core", "running", false)],
        false,
    );
    let d = d.on("SYNO.Core.Package", "get", json!({}));
    let e = uninstall::uninstall(&yes(&d), "Docker", false).unwrap_err();
    assert!(e.to_string().contains("still installed"), "{e}");
    let n = d.writes().len();
    assert!(uninstall::uninstall(&yes(&d), "Core", false).is_err());
    assert_eq!(d.writes().len(), n);
}

#[test]
fn default_volume_is_read_back() {
    let state = Arc::new(Mutex::new(String::new()));
    let s = state.clone();
    let d = FakeDsm::new()
        .on(
            "SYNO.Storage.CGI.Storage",
            "load_info",
            volumes(&["/volume1", "/volume2"]),
        )
        .handle(move |c| {
            if c.api != "SYNO.Core.Package.Setting.Volume" {
                return None;
            }
            let mut st = s.lock().unwrap();
            if c.method == "set" {
                *st = c.params["default_vol"].as_str().unwrap().to_string();
                return Some(Ok(Value::Null));
            }
            Some(if st.is_empty() {
                Err(dsm_error(c, 4501))
            } else {
                Ok(json!({"default_vol": st.clone()}))
            })
        });
    let o = default_volume_text(&d, None);
    assert!(o.contains("No default"), "{o}");
    let o = default_volume_text(&d, Some("/volume2"));
    assert!(o.contains("/volume2") && o.contains("read back"), "{o}");
    assert_eq!(d.writes().len(), 1);
    assert_eq!(d.writes()[0].params["default_vol"], "/volume2");
}

fn default_volume_text(d: &FakeDsm, v: Option<&str>) -> String {
    install::default_volume_command(&d.ctx(), v).unwrap().text
}

#[test]
fn list_marks_what_cannot_be_stopped() {
    let (d, _) = center(
        &[("Docker", "running", true), ("Core", "running", false)],
        true,
    );
    let o = list(&d.ctx()).unwrap();
    assert!(o.text.contains("no (part of DSM)"), "{}", o.text);
    assert!(d.writes().is_empty());
}
