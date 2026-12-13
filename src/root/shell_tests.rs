//! Runs the task script for real in a temporary folder, with the `sh` of this computer.
//! Skipped where there is none (Windows without Git Bash).
use super::script::{OUTPUT_LIMIT, TASK_LIMIT, TaskScript};
use super::*;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Output of a command line, `None` without a usable `sh`.
fn sh(line: &str, args: &[&str]) -> Option<String> {
    let o = Command::new("sh")
        .args(["-c", line, "sh"])
        .args(args)
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim_end().to_string())
}

struct Nas {
    folder: tempfile::TempDir,
    /// The folder as the shell sees it.
    stage: String,
    account: String,
    /// Folder that is searched for commands before all others.
    commands: Option<String>,
}

const UP: &str = "nasctl-up.sh";
const RD: &str = "nasctl-result";

impl Nas {
    fn new() -> Option<Self> {
        let folder = tempfile::Builder::new()
            .prefix("it's $HOME a `stage` ")
            .tempdir()
            .unwrap();
        let path = folder.path().to_str().unwrap().replace('\\', "/");
        let Some(stage) = sh("cd \"$1\" && pwd -P", &[&path]) else {
            eprintln!("skipped: no sh");
            return None;
        };
        Some(Nas {
            folder,
            stage,
            account: sh("id -un", &[]).unwrap(),
            commands: None,
        })
    }
    fn at(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }
    fn start(&self, script: &str, timeout_secs: u64) -> Child {
        let task = TaskScript {
            stage: &self.stage,
            upload: UP,
            result_dir: RD,
            account: &self.account,
            sha256: &hex(&Sha256::digest(script.as_bytes())),
            size: script.len(),
            marker: "genuine",
            timeout_secs,
        }
        .render();
        let path = match &self.commands {
            Some(c) => format!("\nPATH={}:", quote(c)),
            None => "\nPATH=".into(),
        };
        Command::new("sh")
            .args(["-c", &task.replacen("\nPATH=", &path, 1)])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }
    /// Runs `script` as the upload and returns what nasctl makes of the result.
    fn run(&self, script: &str, timeout_secs: u64) -> Result<RootOutput> {
        std::fs::write(self.at(UP), script).unwrap();
        self.finish(self.start(script, timeout_secs))
    }
    fn finish(&self, mut child: Child) -> Result<RootOutput> {
        let file = self.at(RD).join("result");
        wait_until(&mut child, &file);
        let output = read_result("genuine", &std::fs::read(&file).unwrap()).expect("genuine");
        std::fs::remove_dir_all(self.at(RD)).unwrap();
        assert!(child.wait().unwrap().success(), "a task ends with 0");
        let left: Vec<_> = std::fs::read_dir(self.folder.path()).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
        output
    }
}

fn wait_until(child: &mut Child, file: &Path) {
    let begin = Instant::now();
    while std::fs::metadata(file).map_or(0, |m| m.len()) == 0 {
        assert!(child.try_wait().unwrap().is_none(), "ended without result");
        assert!(begin.elapsed().as_secs() < 60, "no result");
        std::thread::sleep(Duration::from_millis(100));
    }
    // The writer may still be at it.
    std::thread::sleep(Duration::from_millis(500));
}

#[test]
fn output_and_exit_status_come_back() {
    let Some(nas) = Nas::new() else { return };
    let o = nas
        .run("printf 'a b\\n'; echo \"it's $0\" >&2; exit 7", 20)
        .unwrap();
    assert_eq!(o.exit, 7);
    assert!(o.output.starts_with("a b\nit's /tmp/nasctl."), "{o:?}");
    let o = nas.run("true", 20).unwrap();
    assert_eq!((o.exit, o.output.as_str()), (0, ""));
}

#[test]
fn a_job_is_stopped_at_its_timeout_with_its_children() {
    let Some(nas) = Nas::new() else { return };
    stops_everything(&nas);
}

/// Git Bash has no `setsid`, the NAS does: Perl stands in for it.
#[test]
fn the_same_with_setsid() {
    let Some(mut nas) = Nas::new() else { return };
    let commands = tempfile::tempdir().unwrap();
    let path = commands.path().to_str().unwrap().replace('\\', "/");
    let script = "#!/bin/sh\necho x >>\"${0%/*}/used\"\n\
                  exec perl -e 'use POSIX; POSIX::setsid(); exec @ARGV' \"$@\"\n";
    std::fs::write(commands.path().join("setsid"), script).unwrap();
    nas.commands = sh(
        "perl -v >&2 && chmod +x \"$1/setsid\" && cd \"$1\" && pwd -P",
        &[&path],
    );
    if nas.commands.is_none() {
        return;
    }
    let o = nas.run("echo a; exit 9", 20).unwrap();
    assert_eq!((o.exit, o.output.as_str()), (9, "a\n"));
    stops_everything(&nas);
    let used = std::fs::read_to_string(commands.path().join("used")).unwrap();
    assert_eq!(used, "x\n".repeat(4));
}

/// The dd of uutils coreutils (Ubuntu's since 25.10) truncates its output to where it stands when
/// it read nothing, which empties a file that is only appended to. Perl stands in for it.
#[test]
fn a_dd_that_truncates_its_output_loses_nothing() {
    let Some(mut nas) = Nas::new() else { return };
    let commands = tempfile::tempdir().unwrap();
    let path = commands.path().to_str().unwrap().replace('\\', "/");
    let script = "#!/bin/sh\nexec perl -e 'my $n = sysread(STDIN, my $b, 65536); defined $n or exit 1; \
                  if ($n) { syswrite(STDOUT, $b) } else { truncate(STDOUT, sysseek(STDOUT, 0, 1)) }'\n";
    std::fs::write(commands.path().join("dd"), script).unwrap();
    nas.commands = sh(
        "perl -v >&2 && chmod +x \"$1/dd\" && cd \"$1\" && pwd -P",
        &[&path],
    );
    if nas.commands.is_none() {
        return;
    }
    let o = nas.run("echo a; exit 4", 20).unwrap();
    assert_eq!((o.exit, o.output.as_str()), (4, "a\n"));
}

fn stops_everything(nas: &Nas) {
    let file = nas.at("alive");
    let script = format!(
        "echo begin; (sleep 6; echo x >{}) & sleep 60",
        quote(&format!("{}/alive", nas.stage))
    );
    let begin = Instant::now();
    let o = nas.run(&script, 2).unwrap();
    assert_eq!(o.exit, 124);
    assert!(o.output.starts_with("begin\n"), "{o:?}");
    assert!(begin.elapsed().as_secs() < 30);
    std::thread::sleep(Duration::from_secs(6));
    assert!(!file.exists(), "a child survived");
}

#[test]
fn a_process_left_behind_does_not_hold_up_the_result() {
    let Some(nas) = Nas::new() else { return };
    let begin = Instant::now();
    let o = nas.run("echo out; sleep 25 & exit 3", 40).unwrap();
    assert_eq!((o.exit, o.output.as_str()), (3, "out\n"));
    assert!(begin.elapsed().as_secs() < 25);
}

#[test]
fn long_output_is_cut_and_the_script_still_finishes() {
    let Some(nas) = Nas::new() else { return };
    let o = nas
        .run("head -c 3000000 /dev/zero | tr '\\0' x; exit 5", 40)
        .unwrap();
    assert_eq!(o.exit, 5);
    assert!(o.output.ends_with("xx\n[nasctl: output cut after 1 MiB]\n"));
    assert!(o.output.len() < OUTPUT_LIMIT + 100);
}

#[test]
fn a_changed_or_replaced_upload_does_not_run() {
    let Some(nas) = Nas::new() else { return };
    let script = "echo good";
    for other in ["echo evil", "echo good; echo evil", ""] {
        std::fs::write(nas.at(UP), other).unwrap();
        let e = nas.finish(nas.start(script, 20)).unwrap_err();
        assert!(e.to_string().contains("changed by somebody"), "{e}");
    }
    let e = nas.finish(nas.start(script, 20)).unwrap_err();
    assert!(e.to_string().contains("missing"), "{e}");
    std::fs::create_dir(nas.at(UP)).unwrap();
    let mut child = nas.start(script, 20);
    wait_until(&mut child, &nas.at(RD).join("result"));
    child.kill().unwrap();
    let file = std::fs::read(nas.at(RD).join("result")).unwrap();
    assert!(read_result("genuine", &file).unwrap().is_err());
}

#[test]
fn an_existing_result_folder_is_not_used() {
    let Some(nas) = Nas::new() else { return };
    std::fs::write(nas.at(UP), "echo good").unwrap();
    std::fs::create_dir(nas.at(RD)).unwrap();
    std::fs::write(nas.at(RD).join("mine"), "x").unwrap();
    assert!(nas.start("echo good", 20).wait().unwrap().success());
    assert!(nas.at(RD).join("mine").exists());
    assert!(!nas.at(RD).join("result").exists());
    assert!(!nas.at(UP).exists());
}

#[test]
fn the_task_script_fits_into_a_task() {
    let long = "x".repeat(200);
    let task = TaskScript {
        stage: &long,
        upload: &long[..40],
        result_dir: &long[..40],
        account: &long[..64],
        sha256: &long[..64],
        size: usize::MAX,
        marker: &long[..64],
        timeout_secs: 86_400,
    }
    .render();
    assert!(task.len() < TASK_LIMIT, "{} bytes", task.len());
    assert!(task.ends_with("finish ok \"$rc\"\n"));
}
