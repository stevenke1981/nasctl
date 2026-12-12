//! Running a script once as root on the NAS. Owned by the manage work package.
//!
//! DSM has no call for this. `TaskRunner` uploads the script to a staging folder, creates a
//! disabled root task that checks and runs it, starts the task once, fetches the result and
//! removes everything again. See [`script`] for what happens on the NAS.
use crate::config::Config;
use crate::dsm::Dsm;
use crate::error::{Error, Result};
use crate::files::{self, pause};
use crate::outcome::safe;
use script::{OUTPUT_LIMIT, TaskScript};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::time::{Duration, Instant};

pub mod scheduler;
mod script;
#[cfg(test)]
mod shell_tests;
#[cfg(test)]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootJob {
    /// Short name shown in Task Scheduler while the job runs, e.g. `audit`.
    pub label: String,
    /// `/bin/sh` script. DSM administrators can read it while it runs: never put a secret in it.
    pub script: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOutput {
    /// The script's own exit status; 124 when it was stopped at the timeout.
    pub exit: i32,
    /// stdout and stderr.
    pub output: String,
}

/// Abstracted so that commands can be tested without a NAS.
pub trait RootRunner: Send + Sync {
    fn run(&self, dsm: &dyn Dsm, config: &Config, job: &RootJob) -> Result<RootOutput>;
}

/// `text` as one word of a `/bin/sh` command line, whatever it contains.
pub fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Uses a temporary Task Scheduler task and a staging folder (`deploy.stage_dir`).
///
/// Notes of its own (output cut, something could not be removed) are added to the output as
/// lines that start with `[nasctl: `.
pub struct TaskRunner;

/// The task must have taken the upload by then.
const START_SECS: u64 = 90;
/// Time for copying, checking and stopping, on top of the job's own timeout.
const EXTRA_SECS: u64 = 120;
const POLL: Duration = Duration::from_secs(1);
/// Unexpected answers in a row before giving up.
const STRIKES: u32 = 5;
/// Room for the heading of the result and for the last chunk of the output.
const RESULT_LIMIT: usize = OUTPUT_LIMIT + 256 * 1024;

impl RootRunner for TaskRunner {
    fn run(&self, dsm: &dyn Dsm, config: &Config, job: &RootJob) -> Result<RootOutput> {
        let label_ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if job.label.is_empty() || job.label.len() > 20 || !job.label.chars().all(label_ok) {
            return Err(Error::Usage(format!("bad job name {:?}", job.label)));
        }
        if !(1..=86_400).contains(&job.timeout_secs) {
            return Err(Error::Usage(
                "the timeout must be 1 to 86400 seconds".into(),
            ));
        }
        if config.deploy.stage_dir.trim().is_empty() {
            return Err(Error::need(
                "running a script as root needs a folder for temporary files: set deploy.stage_dir \
                 in the configuration to a File Station folder your account can write to, e.g. \
                 /docker/.nasctl",
                &["deploy.stage_dir"],
            ));
        }
        let stage = files::clean_path(&config.deploy.stage_dir)?;
        let found = files::stat_one(dsm, &stage)?;
        let account = account(dsm, config)?;
        // Asked for before anything is changed: this can fail or need an answer.
        let token = dsm.confirm_token()?;
        if found.is_none() {
            files::make_folder(dsm, &stage, false)?;
        }
        let real = match found {
            Some(e) => Some(e),
            None => files::stat_one(dsm, &stage)?,
        }
        .filter(|e| e.folder)
        .map(|e| e.real_path)
        .unwrap_or_default();
        if !real.starts_with('/') || real.chars().any(char::is_control) {
            return Err(Error::failed(format!(
                "{} is not a folder, or DSM does not say where it is",
                safe(&stage)
            )));
        }

        let names = Names::random(&stage, &job.label)?;
        let task = TaskScript {
            stage: real.trim_end_matches('/'),
            upload: &names.upload,
            result_dir: &names.result_dir,
            account: &account,
            sha256: &hex(&Sha256::digest(job.script.as_bytes())),
            size: job.script.len(),
            marker: &names.marker,
            timeout_secs: job.timeout_secs,
        }
        .render();
        let mut id = None;
        let result = (|| {
            files::upload(
                dsm,
                &stage,
                &names.upload,
                job.script.len() as u64,
                Box::new(std::io::Cursor::new(job.script.clone().into_bytes())),
                false,
            )?;
            // Never enabled: it only runs when it is started here.
            let schedule = scheduler::Schedule::Daily { hour: 0, minute: 0 };
            id = scheduler::create(dsm, &token, &names.task, &task, schedule, false)?;
            if id.is_none() {
                id = find_task(dsm, &names.task)?;
            }
            let task = id.ok_or_else(|| Error::failed("DSM did not create the task"))?;
            scheduler::run(dsm, task, "root")?;
            eprintln!(
                "nasctl: running {} as root on the NAS (stopped after {} s)",
                names.task, job.timeout_secs
            );
            wait(dsm, &names, job.timeout_secs)
        })();
        let left = match &result {
            // More calls would mean more rejected sign-ins, or talking to a stranger.
            Err(Error::SignIn(_) | Error::AutoBlocked | Error::CertificateChanged { .. }) => {
                vec![format!(
                    "nothing could be removed: task {}, files {} and {}",
                    names.task,
                    names.upload_path(),
                    names.result_path()
                )]
            }
            _ => clean_up(dsm, &names, id),
        };
        report(result, &left)
    }
}

/// Random names, so that nobody can prepare anything under them.
struct Names {
    stage: String,
    task: String,
    upload: String,
    result_dir: String,
    marker: String,
}

impl Names {
    fn random(stage: &str, label: &str) -> Result<Self> {
        Ok(Names {
            stage: stage.to_string(),
            task: format!("{}{label}-{}", scheduler::RESERVED, random_hex(6)?),
            upload: format!("nasctl-{}.sh", random_hex(16)?),
            result_dir: format!("nasctl-{}", random_hex(16)?),
            marker: random_hex(32)?,
        })
    }
    fn upload_path(&self) -> String {
        format!("{}/{}", self.stage, self.upload)
    }
    fn result_path(&self) -> String {
        format!("{}/{}", self.stage, self.result_dir)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn random_hex(bytes: usize) -> Result<String> {
    let mut buffer = vec![0; bytes];
    getrandom::fill(&mut buffer)
        .map_err(|e| Error::failed(format!("no random numbers from the system: {e}")))?;
    Ok(hex(&buffer))
}

/// The account that gets the result.
fn account(dsm: &dyn Dsm, config: &Config) -> Result<String> {
    let mut name = dsm.session()?.account;
    if name.is_empty() {
        name.clone_from(&config.auth.username);
    }
    if name.is_empty() {
        return Err(Error::need(
            "the account nasctl is signed in with is not known: set auth.username",
            &["auth.username"],
        ));
    }
    if name.starts_with('-') || name.chars().any(char::is_control) {
        return Err(Error::failed(format!(
            "unusable account name {:?}",
            safe(&name)
        )));
    }
    Ok(name)
}

fn find_task(dsm: &dyn Dsm, name: &str) -> Result<Option<u64>> {
    let tasks = scheduler::tasks(dsm)?;
    Ok(tasks.into_iter().find(|t| t.name == name).map(|t| t.id))
}

/// Polls for the result. A NAS that does not answer for a while is expected: the script may be
/// changing the network.
fn wait(dsm: &dyn Dsm, names: &Names, timeout_secs: u64) -> Result<RootOutput> {
    let upload = names.upload_path();
    let result = format!("{}/result", names.result_path());
    let begin = Instant::now();
    let limit = timeout_secs + EXTRA_SECS;
    let (mut started, mut strikes) = (false, 0);
    let mut last = None;
    // Counted as well as timed, because tests do not wait between two polls.
    for round in 0..limit {
        pause(POLL);
        let elapsed = round.max(begin.elapsed().as_secs());
        if elapsed >= limit {
            break;
        }
        match look(dsm, &upload, &result, &names.marker) {
            Ok(Look::Done(output)) => return output,
            Ok(Look::Started) => (started, strikes, last) = (true, 0, None),
            Ok(Look::Waiting) => (strikes, last) = (0, None),
            Err(e @ Error::Unreachable(_)) => last = Some(e),
            Err(e @ (Error::Dsm { .. } | Error::Failed(_))) => {
                strikes += 1;
                if strikes >= STRIKES {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        if !started && last.is_none() && elapsed >= START_SECS {
            return Err(Error::failed(format!(
                "the NAS had not started the task after {START_SECS} s; the script was withdrawn"
            )));
        }
    }
    let unknown = "whether the script ran to its end is not known";
    Err(match last {
        Some(Error::Unreachable(m)) => Error::Unreachable(format!("{m}; {unknown}")),
        _ => Error::failed(format!("no result after {limit} s; {unknown}")),
    })
}

enum Look {
    Waiting,
    /// The task has taken the upload.
    Started,
    Done(Result<RootOutput>),
}

fn look(dsm: &dyn Dsm, upload: &str, result: &str, marker: &str) -> Result<Look> {
    // Asked separately: the account may not look into the result's folder before it is finished,
    // and whatever DSM says about that must not count as an answer about the upload.
    match files::stat_one(dsm, result) {
        Ok(Some(_)) => {
            let mut file = Capped(vec![]);
            files::download(dsm, result, &mut file)?;
            let output = read_result(marker, &file.0).ok_or_else(|| {
                Error::failed(
                    "the result in the staging folder was not written by this task; somebody else \
                     who can write there may have replaced it. The script may have run",
                )
            })?;
            return Ok(Look::Done(output));
        }
        Ok(None) | Err(Error::Dsm { .. }) => {}
        Err(e) => return Err(e),
    }
    Ok(match files::stat_one(dsm, upload)? {
        Some(_) => Look::Waiting,
        None => Look::Started,
    })
}

/// Holds a result, but not whatever else somebody puts in its place.
struct Capped(Vec<u8>);

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + data.len() > RESULT_LIMIT {
            return Err(std::io::Error::other("the result file is too large"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `None` when the file is not complete or not from our task.
fn read_result(marker: &str, file: &[u8]) -> Option<Result<RootOutput>> {
    let end = file.iter().position(|b| *b == b'\n')?;
    let heading = std::str::from_utf8(&file[..end]).ok()?;
    let mut words = heading.split(' ');
    if words.next()? != marker {
        return None;
    }
    let state = words.next()?;
    let exit: i32 = words.next()?.parse().ok()?;
    let length: usize = words.next()?.parse().ok()?;
    let body = file[end + 1..].get(..length)?;
    let shown = String::from_utf8_lossy(&body[..length.min(OUTPUT_LIMIT)]).into_owned();
    Some(match state {
        "ok" if length > OUTPUT_LIMIT => Ok(RootOutput {
            exit,
            output: with_note(shown, "output cut after 1 MiB"),
        }),
        "ok" => Ok(RootOutput {
            exit,
            output: shown,
        }),
        "refused" => Err(Error::failed(format!(
            "the script did not run: {}",
            safe(shown.trim())
        ))),
        _ => Err(Error::failed(format!(
            "the script ended with exit status {exit}, but its output could not be saved: is the \
             volume of the staging folder full?"
        ))),
    })
}

fn with_note(mut output: String, note: &str) -> String {
    if !output.is_empty() && !output.ends_with('\n') {
        output.push('\n');
    }
    output + "[nasctl: " + note + "]\n"
}

/// Removes what is there of upload, result and task. Returns what could not be removed.
fn clean_up(dsm: &dyn Dsm, names: &Names, id: Option<u64>) -> Vec<String> {
    let retry = |what: String, step: &dyn Fn() -> Result<()>| {
        let mut error = None;
        for attempt in 0..3 {
            if attempt > 0 {
                pause(Duration::from_secs(2));
            }
            match step() {
                Ok(()) => return None,
                Err(e) => error = Some(e),
            }
        }
        error.map(|e| format!("{what} could not be removed ({e})"))
    };
    let remove_file = |path: String| {
        retry(path.clone(), &|| match files::stat_one(dsm, &path)? {
            Some(_) => files::delete(dsm, &[&path]),
            None => Ok(()),
        })
    };
    // The upload first: without it the task has nothing to run any more. The task last: it ends
    // by itself once the result is gone.
    let upload = remove_file(names.upload_path());
    let result = remove_file(names.result_path());
    let task = retry(format!("task {}", names.task), &|| {
        // Also looked up by name: a `create` whose answer got lost may have worked.
        let listed = find_task(dsm, &names.task);
        match (listed, id) {
            (Ok(Some(id)), _) | (Err(_), Some(id)) => scheduler::delete(dsm, id, "root"),
            (Ok(None), _) => Ok(()),
            (Err(e), None) => Err(e),
        }
    });
    [upload, result, task].into_iter().flatten().collect()
}

/// Adds what is left on the NAS to the result, whichever way the job went.
fn report(result: Result<RootOutput>, left: &[String]) -> Result<RootOutput> {
    if left.is_empty() {
        return result;
    }
    let note = format!("left on the NAS, please remove: {}", left.join("; "));
    Err(match result {
        Ok(mut o) => {
            eprintln!("nasctl: {}", safe(&note));
            o.output = with_note(o.output, &safe(&note));
            return Ok(o);
        }
        Err(Error::Unreachable(m)) => Error::Unreachable(format!("{m}; {note}")),
        Err(Error::SignIn(m)) => Error::SignIn(format!("{m}; {note}")),
        Err(e @ (Error::AutoBlocked | Error::CertificateChanged { .. })) => {
            eprintln!("nasctl: {}", safe(&note));
            e
        }
        Err(e) => Error::failed(format!("{e}; {note}")),
    })
}
