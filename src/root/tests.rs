use super::*;
use crate::testing::{FakeDsm, dsm_error};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn config() -> Config {
    let mut c = Config::default();
    c.deploy.stage_dir = "/docker/.nasctl".into();
    c
}

fn job(script: &str) -> RootJob {
    RootJob {
        label: "test".into(),
        script: script.into(),
        timeout_secs: 5,
    }
}

/// What the simulated NAS has at the moment.
#[derive(Default)]
struct State {
    files: Vec<(String, String)>,
    task: Option<(String, String)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Task {
    Runs,
    NeverStarts,
    ForgesResult,
}

fn value_of(task: &str, name: &str) -> String {
    let line = task.lines().find_map(|l| l.strip_prefix(name)).unwrap();
    line.trim_matches('\'').to_string()
}

/// A NAS with a staging folder and a Task Scheduler. The script answers `out` and exits with 4.
fn nas(behaviour: Task) -> (FakeDsm, Arc<Mutex<State>>) {
    let state = Arc::new(Mutex::new(State::default()));
    let s = state.clone();
    let dsm = FakeDsm::new().handle(move |c| {
        let mut s = s.lock().unwrap();
        let paths = || -> Vec<String> { serde_json::from_value(c.params["path"].clone()).unwrap() };
        Some(Ok(match (c.api.as_str(), c.method.as_str()) {
            ("SYNO.FileStation.List", "getinfo") => {
                let records: Vec<Value> = paths()
                    .iter()
                    .map(|p| {
                        let name = p.rsplit('/').next();
                        if p == "/docker/.nasctl" {
                            return json!({"path": p, "name": name, "isdir": true,
                                "additional": {"real_path": "/volume1/docker/.nasctl"}});
                        }
                        let inside = format!("{p}/");
                        match s
                            .files
                            .iter()
                            .find(|f| f.0 == *p || f.0.starts_with(&inside))
                        {
                            Some(f) => json!({"path": p, "name": name, "isdir": f.0 != *p,
                                "additional": {"size": f.1.len()}}),
                            None => json!({"path": p, "code": 408}),
                        }
                    })
                    .collect();
                json!({ "files": records })
            }
            ("SYNO.FileStation.Upload", "upload") => {
                // The name is not part of the call, so it is put in when the task is created.
                s.files.push(("upload".into(), "echo hi".into()));
                return None;
            }
            ("SYNO.FileStation.Delete", "start") => {
                for p in paths() {
                    let inside = format!("{p}/");
                    s.files.retain(|f| f.0 != p && !f.0.starts_with(&inside));
                }
                json!({"taskid": "d"})
            }
            ("SYNO.FileStation.Delete", "status") => json!({"finished": true}),
            ("SYNO.FileStation.Download", "download") => {
                let p = c.params["path"].as_str().unwrap();
                json!(s.files.iter().find(|f| f.0 == p).unwrap().1)
            }
            ("SYNO.Core.TaskScheduler.Root", "create") => {
                let extra: Value =
                    serde_json::from_str(c.params["extra"].as_str().unwrap()).unwrap();
                s.task = Some((
                    c.params["name"].as_str().unwrap().into(),
                    extra["script"].as_str().unwrap().into(),
                ));
                json!({"id": 9})
            }
            ("SYNO.Core.TaskScheduler", "run") => {
                let script = s.task.as_ref().unwrap().1.clone();
                let (mark, rd) = (value_of(&script, "mark="), value_of(&script, "rd="));
                if behaviour != Task::NeverStarts {
                    s.files.clear();
                    let mark = if behaviour == Task::Runs {
                        &mark
                    } else {
                        "forged"
                    };
                    s.files.push((
                        format!("/docker/.nasctl/{rd}/result"),
                        format!("{mark} ok 4 4\nout\n"),
                    ));
                }
                Value::Null
            }
            ("SYNO.Core.TaskScheduler", "delete") => {
                s.task = None;
                Value::Null
            }
            ("SYNO.Core.TaskScheduler", "list") => {
                let tasks: Vec<Value> = s
                    .task
                    .iter()
                    .map(|t| json!({"id": 9, "name": t.0, "real_owner": "root"}))
                    .collect();
                json!({ "tasks": tasks })
            }
            _ => return None,
        }))
    });
    (dsm, state)
}

/// `FakeDsm` does not tell handlers the name of an upload; this puts the file where it belongs.
struct Named(FakeDsm, Arc<Mutex<State>>);

impl Dsm for Named {
    fn call(&self, c: &crate::dsm::Call) -> Result<Value> {
        self.0.call(c)
    }
    fn upload(
        &self,
        c: &crate::dsm::Call,
        name: &str,
        size: u64,
        body: Box<dyn std::io::Read + Send>,
    ) -> Result<Value> {
        let _ = self.0.upload(c, name, size, body);
        let folder = c.params["path"].as_str().unwrap();
        for f in &mut self.1.lock().unwrap().files {
            if f.0 == "upload" {
                f.0 = format!("{folder}/{name}");
            }
        }
        Ok(Value::Null)
    }
    fn download(&self, c: &crate::dsm::Call, to: &mut dyn Write) -> Result<u64> {
        self.0.download(c, to)
    }
    fn confirm_token(&self) -> Result<crate::secret::Secret> {
        self.0.confirm_token()
    }
    fn session(&self) -> Result<crate::dsm::SessionInfo> {
        self.0.session()
    }
}

fn run(dsm: &FakeDsm, state: &Arc<Mutex<State>>) -> Result<RootOutput> {
    TaskRunner.run(
        &Named(dsm.clone(), state.clone()),
        &config(),
        &job("echo hi"),
    )
}

fn assert_clean(state: &Arc<Mutex<State>>) {
    let s = state.lock().unwrap();
    assert!(s.files.is_empty(), "{:?}", s.files);
    assert!(s.task.is_none());
}

#[test]
fn a_job_runs_and_leaves_nothing_behind() {
    let (dsm, state) = nas(Task::Runs);
    let o = run(&dsm, &state).unwrap();
    assert_eq!((o.exit, o.output.as_str()), (4, "out\n"));
    assert_clean(&state);
    let calls = dsm.writes();
    let labels: Vec<String> = calls.iter().map(|c| c.label()).collect();
    assert_eq!(
        labels,
        [
            "SYNO.FileStation.Upload upload",
            "SYNO.Core.TaskScheduler.Root create",
            "SYNO.Core.TaskScheduler run",
            "SYNO.FileStation.Delete start",
            "SYNO.Core.TaskScheduler delete",
        ]
    );
    let create = &calls[1];
    assert_eq!(create.version, Some(4));
    assert_eq!(create.params["enable"], false);
    assert_eq!(create.params["SynoConfirmPWToken"], "confirm-token");
    assert!(create.params["schedule"].is_string());
    let reference = json!([{"id": 9, "real_owner": "root"}]);
    for c in [&calls[2], &calls[4]] {
        assert_eq!((c.version, &c.params["tasks"]), (Some(2), &reference));
    }
    assert_eq!(dsm.uploads()[0].body, b"echo hi");
}

#[test]
fn a_forged_result_is_rejected() {
    let (dsm, state) = nas(Task::ForgesResult);
    let e = run(&dsm, &state).unwrap_err();
    assert!(e.to_string().contains("not written by this task"), "{e}");
    assert_clean(&state);
}

#[test]
fn a_task_that_never_starts_is_withdrawn() {
    let (dsm, state) = nas(Task::NeverStarts);
    let e = run(&dsm, &state).unwrap_err();
    assert!(e.to_string().contains("had not started"), "{e}");
    assert_clean(&state);
}

#[test]
fn every_failing_step_cleans_up() {
    for (api, method) in [
        ("SYNO.Core.TaskScheduler.Root", "create"),
        ("SYNO.Core.TaskScheduler", "run"),
        ("SYNO.FileStation.Download", "download"),
    ] {
        let (dsm, state) = nas(Task::Runs);
        let dsm = dsm.fails(api, method, 117);
        let e = run(&dsm, &state).unwrap_err();
        assert!(e.to_string().contains("117"), "{e}");
        assert!(!e.to_string().contains("confirm-token"));
        assert_clean(&state);
    }
}

#[test]
fn a_task_whose_creation_seemed_to_fail_is_found_by_name() {
    let (dsm, state) = nas(Task::Runs);
    let lost = state.clone();
    let dsm = dsm.handle(move |c| {
        (c.api == "SYNO.Core.TaskScheduler.Root").then(|| {
            let name = c.params["name"].as_str().unwrap().to_string();
            lost.lock().unwrap().task = Some((name, String::new()));
            Err(Error::Unreachable("connection lost".into()))
        })
    });
    let e = run(&dsm, &state).unwrap_err();
    assert_eq!(e.exit_code(), 6);
    assert_clean(&state);
}

#[test]
fn what_cannot_be_removed_is_reported() {
    let (dsm, state) = nas(Task::Runs);
    let dsm = dsm.fails("SYNO.Core.TaskScheduler", "delete", 100).fails(
        "SYNO.FileStation.Delete",
        "start",
        900,
    );
    let o = run(&dsm, &state).unwrap();
    assert_eq!(o.exit, 4);
    assert!(o.output.starts_with("out\n[nasctl: left on the NAS"));
    assert!(o.output.contains("task nasctl-test-"), "{}", o.output);
    assert!(o.output.contains("/docker/.nasctl/nasctl-"));
}

#[test]
fn a_rejected_sign_in_is_not_repeated_for_the_clean_up() {
    let (dsm, state) = nas(Task::Runs);
    let dsm =
        dsm.handle(|c| (c.method == "run").then(|| Err(Error::SignIn("wrong password".into()))));
    let e = run(&dsm, &state).unwrap_err();
    assert_eq!(e.exit_code(), 4);
    assert!(e.to_string().contains("nothing could be removed"), "{e}");
    assert_eq!(dsm.calls().last().unwrap().method, "run");
}

#[test]
fn nothing_is_sent_without_a_staging_folder() {
    let dsm = FakeDsm::new();
    let e = TaskRunner
        .run(&dsm, &Config::default(), &job("true"))
        .unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(dsm.calls().is_empty());
}

#[test]
fn a_missing_staging_folder_is_created_after_the_password_was_confirmed() {
    let made = Arc::new(Mutex::new(false));
    let (m1, m2) = (made.clone(), made.clone());
    let dsm = FakeDsm::new()
        .handle(move |c| {
            (c.method == "getinfo").then(|| {
                let code = if *m1.lock().unwrap() { 0 } else { 408 };
                Ok(
                    json!({"files": [{"path": "/docker/.nasctl", "isdir": true, "code": code,
                    "additional": {"real_path": "/volume1/docker/.nasctl"}}]}),
                )
            })
        })
        .handle(move |c| {
            (c.api == "SYNO.FileStation.CreateFolder").then(|| {
                *m2.lock().unwrap() = true;
                Ok(Value::Null)
            })
        })
        .handle(|c| (c.method == "upload").then(|| Err(dsm_error(c, 407))));
    assert!(TaskRunner.run(&dsm, &config(), &job("true")).is_err());
    assert_eq!(dsm.writes()[0].params["name"], json!([".nasctl"]));
    assert_eq!(dsm.writes()[1].method, "upload");
}

#[test]
fn results() {
    let read = |s: &str| read_result("m", s.as_bytes());
    assert_eq!(read("m ok 0 2\nab").unwrap().unwrap().output, "ab");
    for incomplete in ["", "m ok 0 2", "m ok 0 2\na", "x ok 0 0\n", "m ok\n", "m\n"] {
        assert!(read(incomplete).is_none(), "{incomplete:?}");
    }
    assert!(read("m refused 0 3\nwhy").unwrap().is_err());
    assert!(read("m lost 3 0\n").unwrap().is_err());
}

#[test]
fn quoting() {
    assert_eq!(quote("a'b $(x)"), r"'a'\''b $(x)'");
}
