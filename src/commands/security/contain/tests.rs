use super::*;
use crate::commands::security::fake_nas::FakeNas;
use crate::commands::security::process::tests::process;
use crate::commands::security::reply::tests::{section, sh};
use crate::root::RootOutput;
use crate::testing::FakeRoot;
use std::sync::{Arc, Mutex};

type Row = (u32, &'static str, &'static str, u64);

/// A NAS whose processes are `rows` (id, program, state, open encrypted files); records scripts.
#[derive(Clone)]
struct Fake {
    nas: FakeNas,
    rows: Arc<Mutex<Vec<Row>>>,
    scripts: Arc<Mutex<Vec<String>>>,
    dir: Arc<tempfile::TempDir>,
}

impl Fake {
    fn new(rows: &[Row]) -> Self {
        Fake {
            nas: FakeNas::healthy(),
            rows: Arc::new(Mutex::new(rows.to_vec())),
            scripts: Arc::default(),
            dir: Arc::new(tempfile::tempdir().unwrap()),
        }
    }
    fn ctx(&self, yes: bool) -> Ctx {
        let mut ctx = self.nas.dsm.ctx();
        ctx.yes = yes;
        let me = self.clone();
        ctx.root = Box::new(FakeRoot::new(move |job| {
            me.scripts.lock().unwrap().push(job.script.clone());
            let output = me.answer(&job.script);
            Ok(RootOutput { exit: 0, output })
        }));
        ctx
    }
    fn answer(&self, script: &str) -> String {
        let mut rows = self.rows.lock().unwrap();
        if script.contains("SIG=") {
            let stop = script.contains("SIG=STOP");
            let mut answers = Vec::new();
            for l in script.lines().filter_map(|l| l.strip_prefix("act ")) {
                let pid: u32 = l.split(' ').next().unwrap().parse().unwrap();
                match rows.iter_mut().find(|r| r.0 == pid) {
                    Some(r) => {
                        r.2 = if stop { "T" } else { "R" };
                        answers.push((pid.to_string(), if stop { "frozen" } else { "continued" }));
                    }
                    None => answers.push((pid.to_string(), "gone")),
                }
            }
            let rows: Vec<[&str; 2]> = answers.iter().map(|(p, r)| [p.as_str(), *r]).collect();
            let rows: Vec<&[&str]> = rows.iter().map(|r| r.as_slice()).collect();
            return section("signals", &rows);
        }
        let text: Vec<Vec<String>> = rows
            .iter()
            .map(|(pid, exe, state, files)| {
                let name = exe.rsplit('/').next().unwrap();
                [
                    &pid.to_string(),
                    "500",
                    "1",
                    state,
                    exe,
                    name,
                    exe,
                    &files.to_string(),
                    "",
                ]
                .map(str::to_string)
                .to_vec()
            })
            .collect();
        let text: Vec<Vec<&str>> = text
            .iter()
            .map(|r| r.iter().map(String::as_str).collect())
            .collect();
        let text: Vec<&[&str]> = text.iter().map(Vec::as_slice).collect();
        section("self", &[&["4000"]])
            + &section("boot", &[&["b00t"]])
            + &section("processes", &text)
    }
    fn run(&self, args: &Args) -> Result<Outcome> {
        run_in(&self.ctx(true), args, self.dir.path())
    }
    fn record(&self) -> Option<Record> {
        Record::load(&record::file(self.dir.path(), "nas")).unwrap()
    }
    fn signals(&self) -> Vec<String> {
        let scripts = self.scripts.lock().unwrap();
        scripts
            .iter()
            .flat_map(|s| s.lines())
            .filter(|l| l.starts_with("act ") || l.starts_with("SIG="))
            .map(str::to_string)
            .collect()
    }
}

fn targets(all: Vec<Process>, pids: &[u32]) -> (Vec<u32>, usize) {
    let l = choose(all, pids, &["77".to_string()]);
    (l.targets.iter().map(|p| p.pid).collect(), l.refused.len())
}

#[test]
fn who_is_frozen() {
    let writing = |pid, exe| {
        let mut p = process(pid, exe);
        p.open_files = 2;
        p
    };
    let all = || {
        vec![
            process(1, "/tmp/libgld"),
            process(2, ""),
            writing(3, ""),
            process(5, "/usr/bin/libgld"),
            process(6, "/tmp/x"),
            writing(7, "/opt/unknown"),
            writing(8, "/usr/bin/smbd"),
            writing(9, "/volume1/@appstore/Drive/cloudsync"),
            process(10, "/usr/bin/vim"),
            process(77, "/tmp/nasctl.sh"),
        ]
    };
    assert_eq!(targets(all(), &[]), (vec![5, 6, 7], 0));
    // Asked for: only these, but never the system or the script itself.
    assert_eq!(targets(all(), &[10, 1, 2, 3, 77, 999]), (vec![10], 5));
    // For a Synology program, the owner's word and one sign are the two reasons.
    assert_eq!(targets(all(), &[8]), (vec![8], 0));
    assert_eq!(
        targets(vec![process(8, "/usr/bin/smbd")], &[8]),
        (vec![], 1)
    );
    let mut named = writing(9, "/volume1/@appstore/Drive/qnetd");
    named.name = "qnetd".into();
    assert_eq!(targets(vec![named], &[]), (vec![9], 0));
}

#[test]
fn freezes_after_confirmation_and_records_it() {
    let fake = Fake::new(&[
        (50, "/usr/bin/libgld", "R", 1),
        (51, "/usr/bin/vim", "S", 0),
    ]);
    let e = run_in(&fake.ctx(false), &Args::default(), fake.dir.path()).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(fake.signals().is_empty() && fake.record().is_none());

    let o = fake.run(&Args::default()).unwrap();
    assert_eq!(o.exit, 0, "{}", o.text);
    let exe = "2f7573722f62696e2f6c6962676c64";
    assert_eq!(
        fake.signals(),
        [
            "SIG=STOP; GOAL=frozen; BOOT=62303074".to_string(),
            format!("act 50 500 {exe}")
        ]
    );
    for s in fake.scripts.lock().unwrap().iter() {
        assert!(!s.contains("KILL") && !s.contains("kill -9") && !s.contains("TERM"));
    }
    assert!(fake.nas.dsm.writes().is_empty());
    assert_eq!(fake.record().unwrap().processes[0].pid, 50);

    let release = Args {
        release: true,
        ..Args::default()
    };
    let o = fake.run(&release).unwrap();
    assert_eq!(o.exit, 0, "{}", o.text);
    assert_eq!(fake.signals()[3], format!("act 50 500 {exe}"));
    assert!(fake.signals()[2].starts_with("SIG=CONT"));
    assert!(fake.record().is_none());
    assert!(fake.run(&release).is_err(), "nothing is left to release");
}

#[test]
fn what_cannot_be_confirmed_stays_recorded() {
    let fake = Fake::new(&[(50, "/tmp/x", "R", 0)]);
    let mut ctx = fake.ctx(true);
    let me = fake.clone();
    ctx.root = Box::new(FakeRoot::new(move |job| {
        if job.script.contains("SIG=") {
            return Err(Error::Unreachable("timeout".into()));
        }
        let output = me.answer(&job.script);
        Ok(RootOutput { exit: 0, output })
    }));
    let o = run_in(&ctx, &Args::default(), fake.dir.path()).unwrap();
    assert_eq!(o.exit, 1);
    assert!(o.text.contains("unknown  50") && o.text.contains("STILL RUNNING"));
    assert_eq!(fake.record().unwrap().processes.len(), 1);
}

#[test]
fn stops_only_running_sync_packages_and_starts_only_those() {
    let fake = Fake::new(&[]);
    let package = |id: &str, s: &str| json!({"id": id, "additional": {"status": s}});
    fake.nas.set(
        "/packages",
        json!([
            package("CloudSync", "running"),
            package("SynologyDrive", "stop"),
            package("HyperBackup", "running"),
            package("Git", "running"),
        ]),
    );
    let args = Args {
        stop_sync: true,
        ..Args::default()
    };
    let o = fake.run(&args).unwrap();
    assert_eq!(o.data["packages"], json!(["CloudSync", "HyperBackup"]));
    assert_eq!(fake.nas.dsm.writes().len(), 2);
    let release = Args {
        release: true,
        ..Args::default()
    };
    assert_eq!(fake.run(&release).unwrap().exit, 0);
    assert_eq!(fake.nas.get("/packages/0/additional/status"), "running");
    assert_eq!(fake.nas.get("/packages/1/additional/status"), "stop");
    assert!(fake.record().is_none());
}

#[test]
fn sync_is_stopped_even_if_the_processes_cannot_be_listed() {
    let fake = Fake::new(&[]);
    fake.nas.set(
        "/packages",
        json!([{"id": "CloudSync", "additional": {"status": "running"}}]),
    );
    let mut ctx = fake.ctx(true);
    ctx.root = Box::new(FakeRoot::new(|_| Err(Error::failed("no Task Scheduler"))));
    let args = Args {
        stop_sync: true,
        ..Args::default()
    };
    let o = run_in(&ctx, &args, fake.dir.path()).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["packages"], json!(["CloudSync"]));
    assert!(run_in(&ctx, &Args::default(), fake.dir.path()).is_err());
}

/// Without `deploy.stage_dir` no root script runs, but there is a session.
#[test]
fn sync_is_stopped_without_a_staging_folder() {
    let fake = Fake::new(&[]);
    fake.nas.set(
        "/packages",
        json!([{"id": "CloudSync", "additional": {"status": "running"}}]),
    );
    let mut ctx = fake.ctx(true);
    ctx.root = Box::new(crate::root::TaskRunner);
    let args = Args {
        stop_sync: true,
        ..Args::default()
    };
    let o = run_in(&ctx, &args, fake.dir.path()).unwrap();
    assert_eq!(o.exit, 1);
    assert_eq!(o.data["packages"], json!(["CloudSync"]));
    assert!(o.text.contains("deploy.stage_dir"), "{}", o.text);
}

#[test]
fn a_truncated_list_is_an_incomplete_result() {
    for rows in [&[][..], &[(50, "/usr/bin/libgld", "R", 1)][..]] {
        let fake = Fake::new(rows);
        let mut ctx = fake.ctx(true);
        let me = fake.clone();
        ctx.root = Box::new(FakeRoot::new(move |job| {
            let output = me
                .answer(&job.script)
                .replace("\nE processes ", "\nT processes ")
                .replace("B processes\nE ", "B processes\nT ");
            Ok(RootOutput { exit: 0, output })
        }));
        let o = run_in(&ctx, &Args::default(), fake.dir.path()).unwrap();
        assert_eq!(o.exit, 1, "{}", o.text);
        assert_eq!(o.text.matches("more suspicious processes").count(), 1);
    }
}

#[test]
fn records_are_checked_before_they_become_a_root_script() {
    let dir = tempfile::tempdir().unwrap();
    let file = record::file(dir.path(), "../my nas");
    assert_eq!(file.parent(), Some(dir.path()));
    let mut r = Record {
        origin: "https://192.0.2.10:5001".into(),
        boot: "62".into(),
        processes: vec![Frozen::from(&process(5, "/tmp/x"))],
        packages: vec![],
    };
    r.save(&file).unwrap();
    assert_eq!(Record::load(&file).unwrap().unwrap(), r);
    assert!(r.check_nas("https://192.0.2.99:5001", &[]).is_err());
    assert!(
        r.check_nas(
            "https://192.0.2.99:5001",
            &["https://192.0.2.10:5001/".into()]
        )
        .is_ok()
    );
    for (boot, exe) in [("62; reboot", "2f"), ("62", "2f; reboot"), ("", "2f")] {
        r.boot = boot.into();
        r.processes[0].exe_raw = exe.into();
        r.save(&file).unwrap();
        assert!(Record::load(&file).is_err());
    }
}

/// Freezes and continues a real process where `sh` offers /proc. The NAS is Linux; macOS has no
/// /proc at all, so there the test has nothing to run against.
#[test]
fn the_signal_script_works() {
    let proc = "[ -r /proc/$$/stat ] && echo yes";
    if sh(proc).is_none_or(|o| o.trim() != "yes") {
        eprintln!("skipped: no /proc");
        return;
    }
    let script = |sig: &str, goal: &str, act: &str| {
        format!(
            "{PRELUDE}{PROCESSES}SIG={sig}; GOAL={goal}; \
             BOOT=$(hex \"$(cat /proc/sys/kernel/random/boot_id)\")\n{SIGNAL}{act}end\n"
        )
    };
    // Process 1, the shell itself, a wrong start time, a wrong program, then the right process
    // twice (frozen already), the way back, and a process that does not exist.
    let act = "act 1 1 2f\npstat $$; act $$ $START \"$(hex \"$(exe_of $$)\")\"\n\
               sleep 60 & p=$!; sleep 1; pstat $p; t=$START; x=$(hex \"$(exe_of $p)\")\n\
               act $p 1 \"$x\"; act $p $t 2f; act $p $t \"$x\"; act $p $t \"$x\"\n\
               pstat $p; row state \"$STATE\"\n\
               SIG=CONT; GOAL=continued; act $p $t \"$x\"; pstat $p; row state \"$STATE\"\n\
               kill $p; act 999999 1 2f\n";
    let Some(out) = sh(&script("STOP", "frozen", act)) else {
        return;
    };
    let reply = reply::parse(&out);
    let results: Vec<_> = reply
        .section("signals")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[1].text.clone())
        .collect();
    let expected = [
        "refused",
        "refused",
        "gone",
        "changed",
        "frozen",
        "frozen",
        "T",
        "continued",
        "S",
        "gone",
    ];
    assert_eq!(results, expected, "{out}");
}
