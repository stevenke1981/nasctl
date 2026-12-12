//! `incident contain`: freezes the processes that encrypt, without ending them, because the keys
//! may exist only in their memory. Everything done is recorded first, so that `--release` can
//! undo exactly that.
mod record;

use super::process::{self, Process, Reason};
use super::reply::{self, PRELUDE, PROCESSES, Reply};
use super::state::{self, PACKAGE_CONTROL};
use crate::config::state_dir;
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use crate::root::RootJob;
use record::{Frozen, Record};
use serde::Serialize;
use serde_json::json;
use std::path::Path;

#[derive(Debug, Default, clap::Args)]
pub struct Args {
    /// Freeze this process instead of the suspicious ones; can be repeated
    #[arg(long, value_name = "PID")]
    pub pid: Vec<u32>,
    /// Also stop Cloud Sync, Synology Drive and Hyper Backup, so that encrypted files do not
    /// replace good copies
    #[arg(long)]
    pub stop_sync: bool,
    /// Let the frozen processes go on and start the stopped packages again
    #[arg(long, conflicts_with_all = ["pid", "stop_sync"])]
    pub release: bool,
}

const SYNC_PACKAGES: [&str; 3] = ["CloudSync", "SynologyDrive", "HyperBackup"];

/// Checks the process once more right before the signal: the id may have been given to another
/// program since the list was made. `$SIG`, `$GOAL` and `$BOOT` are set by the caller.
const SIGNAL: &str = r#"ancestors
stopped() { case $STATE in T|t) return 0 ;; *) return 1 ;; esac; }
reached() { if [ "$SIG" = STOP ]; then stopped; else ! stopped; fi; }
act() {
  if [ "$1" -le 1 ]; then row "$1" refused; return; fi
  for a in $SELF; do
    if [ "$a" = "$1" ]; then row "$1" refused; return; fi
  done
  if [ "$(hex "$(cat /proc/sys/kernel/random/boot_id)")" != "$BOOT" ]; then row "$1" gone; return; fi
  if ! pstat "$1" || [ "$START" != "$2" ]; then row "$1" gone; return; fi
  e=$(exe_of "$1")
  if [ -z "$e" ]; then row "$1" refused; return; fi
  if [ "$(hex "$e")" != "$3" ]; then row "$1" changed; return; fi
  if ! reached; then kill -s "$SIG" "$1" || { row "$1" failed; return; }; fi
  for i in 1 2 3 4; do
    if ! pstat "$1"; then row "$1" gone; return; fi
    if [ "$START" != "$2" ]; then kill -s CONT "$1"; row "$1" gone; return; fi
    if reached; then row "$1" "$GOAL"; return; fi
    sleep 1
  done
  row "$1" failed
}
begin signals 400
"#;

#[derive(Debug, Clone, PartialEq, Serialize)]
struct Signalled {
    pid: u32,
    exe: String,
    /// `frozen` or `continued` when it worked; `gone`, `changed`, `refused`, `failed`, or
    /// `unknown` when the script did not answer.
    result: String,
}

#[derive(Debug, Default)]
struct List {
    /// To be frozen.
    targets: Vec<Process>,
    /// Suspicious, but left alone, with the reason.
    spared: Vec<(Process, String)>,
    /// Asked for with `--pid`, but not possible.
    refused: Vec<String>,
    /// There were more processes than the script can report.
    truncated: bool,
    boot: String,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_in(ctx, args, &state_dir()?)
}

fn run_in(ctx: &Ctx, args: &Args, dir: &Path) -> Result<Outcome> {
    let origin = ctx.dsm.session()?.origin;
    let file = record::file(dir, &ctx.config.nas.name);
    if args.release {
        release(ctx, &file, &origin)
    } else {
        contain(ctx, args, &file, origin)
    }
}

fn root(ctx: &Ctx, script: String, timeout_secs: u64) -> Result<Reply> {
    let job = RootJob {
        label: "contain".into(),
        script: format!("{PRELUDE}{PROCESSES}{script}"),
        timeout_secs,
    };
    Ok(reply::parse(
        &ctx.root.run(&*ctx.dsm, &ctx.config, &job)?.output,
    ))
}

fn list(ctx: &Ctx, pids: &[u32]) -> Result<List> {
    let want: Vec<String> = pids.iter().map(u32::to_string).collect();
    let script = format!("WANT=\"{}\"\n{}", want.join(" "), process::LIST);
    let reply = root(ctx, script, 180)?;
    let section = |n| reply.section(n).map_err(Error::Failed);
    let own: Vec<String> = section("self")?
        .rows
        .iter()
        .flatten()
        .map(|f| f.text.clone())
        .collect();
    if own.is_empty() {
        return Err(Error::failed("the script could not identify itself"));
    }
    let boot = section("boot")?
        .rows
        .first()
        .and_then(|r| r.first())
        .map(|f| f.raw.clone())
        .ok_or_else(|| Error::failed("the script did not report the boot id"))?;
    let processes = section("processes")?;
    let all = process::read(processes)
        .ok_or_else(|| Error::failed("the list of processes has an unexpected form"))?;
    Ok(List {
        boot,
        truncated: processes.truncated,
        ..choose(all, pids, &own)
    })
}

const TRUNCATED: &str = "there are more suspicious processes than the script can report, so some may \
                         still be encrypting; run this command again";

/// Who is frozen. Never process 1, kernel threads, or the script and its parents.
fn choose(all: Vec<Process>, pids: &[u32], own: &[String]) -> List {
    let mut out = List::default();
    let own = process::own(&all, own);
    for pid in pids {
        if !all.iter().any(|p| p.pid == *pid) {
            out.refused.push(format!("{pid}: no such process"));
        }
    }
    for p in all {
        let asked = pids.contains(&p.pid);
        let reasons = p.reasons();
        let protected = p.pid <= 1 || p.is_kernel() || own.contains(&p.pid);
        if protected {
            if asked {
                out.refused
                    .push(format!("{}: part of the system or of nasctl", p.pid));
            }
            continue;
        }
        if !pids.is_empty() {
            match (asked, p.is_synology() && reasons.is_empty()) {
                (true, true) => out.refused.push(format!(
                    "{} {}: belongs to DSM, and nothing about it is suspicious",
                    p.pid, p.exe
                )),
                (true, false) => out.targets.push(p),
                (false, _) if !reasons.is_empty() => {
                    out.spared.push((p, "not asked for".to_string()));
                }
                _ => {}
            }
        } else if reasons.is_empty() {
            continue;
        } else if p.is_synology() && reasons.len() < 2 {
            let why = "belongs to DSM; probably another computer encrypts through it. Disconnect \
                       that computer";
            out.spared.push((p, why.into()));
        } else if reasons == [Reason::TemporaryScript] {
            let why = "scheduled tasks look like this too; freeze it with --pid if it is not yours";
            out.spared.push((p, why.into()));
        } else {
            out.targets.push(p);
        }
    }
    out
}

fn signal(ctx: &Ctx, frozen: &[Frozen], boot: &str, stop: bool) -> Vec<Signalled> {
    let (sig, goal) = if stop {
        ("STOP", "frozen")
    } else {
        ("CONT", "continued")
    };
    let mut script = format!("SIG={sig}; GOAL={goal}; BOOT={boot}\n{SIGNAL}");
    for f in frozen {
        script += &format!("act {} {} {}\n", f.pid, f.start, f.exe_raw);
    }
    script += "end\n";
    let timeout = 60 + 5 * frozen.len() as u64;
    let reply = root(ctx, script, timeout);
    let answer = |pid: u32| -> Option<String> {
        let reply = reply.as_ref().ok()?;
        let rows = &reply.section("signals").ok()?.rows;
        let row = rows.iter().find(|r| r[0].text == pid.to_string())?;
        Some(row.get(1)?.text.clone())
    };
    frozen
        .iter()
        .map(|f| Signalled {
            pid: f.pid,
            exe: f.exe.clone(),
            result: answer(f.pid).unwrap_or_else(|| "unknown".into()),
        })
        .collect()
}

fn contain(ctx: &Ctx, args: &Args, file: &Path, origin: String) -> Result<Outcome> {
    let dsm = &*ctx.dsm;
    let mut record = Record::load(file)?.unwrap_or_default();
    record.check_nas(&origin, &ctx.config.nas.origins)?;
    let mut problems: Vec<String> = Vec::new();
    // Stopping the synchronisation is worth it even when the processes cannot be listed.
    let list = match list(ctx, &args.pid) {
        Ok(l) => l,
        Err(e) if args.stop_sync && !super::audit::no_session(dsm, &e) => {
            problems.push(format!("the processes could not be listed: {e}"));
            List::default()
        }
        Err(e) => return Err(e),
    };
    problems.extend(list.refused.iter().cloned());
    if list.truncated {
        problems.push(TRUNCATED.into());
    }
    let mut sync = Vec::new();
    if args.stop_sync {
        match state::packages(dsm) {
            Ok(p) => sync.extend(
                p.into_iter()
                    .filter(|p| SYNC_PACKAGES.contains(&p.id.as_str()) && p.running != Some(false))
                    .map(|p| p.id),
            ),
            Err(e) => problems.push(format!("the packages could not be listed: {e}")),
        }
    }
    let mut text = String::new();
    for p in &list.targets {
        text += &format!("  {}\n", safe(&p.describe()));
    }
    for (p, why) in &list.spared {
        text += &format!("  left alone: {}: {}\n", safe(&p.describe()), safe(why));
    }
    if list.targets.is_empty() && sync.is_empty() {
        text += "No process has to be frozen.\n";
        for p in &problems {
            text += &format!("problem: {}\n", safe(p));
        }
        let data =
            json!({"processes": [], "spared": spared(&list), "packages": [], "problems": problems});
        return Ok(Outcome::new(data, text).with_exit((!problems.is_empty()).into()));
    }
    eprint!("{text}");
    let mut what = Vec::new();
    if !list.targets.is_empty() {
        what.push(format!("Freeze {} processes", list.targets.len()));
    }
    if !sync.is_empty() {
        what.push(format!("stop {}", sync.join(", ")));
    }
    ctx.confirm(&format!("{}?", what.join(" and ")))?;

    let frozen: Vec<Frozen> = list.targets.iter().map(Frozen::from).collect();
    record.origin = origin;
    if !frozen.is_empty() {
        record.add_processes(&frozen, &list.boot);
        record.save(file)?;
    }
    let mut done = Vec::new();
    if !frozen.is_empty() {
        done = signal(ctx, &frozen, &list.boot, true);
        // What was certainly not frozen must not be continued later.
        record.forget(&done, &["gone", "changed", "refused"]);
        record.save(file)?;
    }
    let mut stopped = Vec::new();
    for id in sync {
        if !record.packages.contains(&id) {
            record.packages.push(id.clone());
        }
        record.save(file)?;
        match dsm
            .call(&control("stop", &id))
            .and_then(|_| state::wait_package(dsm, &id, false))
        {
            Ok(()) => stopped.push(id),
            Err(e) => problems.push(format!("stop {id}: {e}")),
        }
    }
    let mut out = String::new();
    for s in &done {
        out += &format!("{}  {} {}\n", safe(&s.result), s.pid, safe(&s.exe));
    }
    for id in &stopped {
        out += &format!("stopped  {}\n", safe(id));
    }
    // Processes that were started in the meantime.
    let mut remaining: Vec<String> = Vec::new();
    if !done.is_empty() {
        match self::list(ctx, &args.pid) {
            Ok(l) => {
                remaining.extend(
                    l.targets
                        .iter()
                        .filter(|p| !matches!(p.state.as_str(), "T" | "t"))
                        .map(Process::describe),
                );
                if l.truncated && !list.truncated {
                    problems.push(TRUNCATED.into());
                }
            }
            Err(e) => problems.push(format!("the result could not be checked: {e}")),
        }
    }
    for p in &remaining {
        out += &format!("STILL RUNNING  {}\n", safe(p));
    }
    for p in &problems {
        out += &format!("problem: {}\n", safe(p));
    }
    out += "\nDo not switch the NAS off or restart it: the keys may be in the memory of the \
            frozen processes.\ndocs/incident.md says what to preserve and whom to ask. `nasctl \
            incident contain --release` undoes this.\n";
    let incomplete =
        !problems.is_empty() || !remaining.is_empty() || done.iter().any(|s| s.result != "frozen");
    let data = json!({
        "processes": list.targets, "results": done, "spared": spared(&list),
        "packages": stopped, "still_running": remaining, "problems": problems,
        "record": file.display().to_string(),
    });
    Ok(Outcome::new(data, out).with_exit(incomplete.into()))
}

fn spared(list: &List) -> Vec<serde_json::Value> {
    list.spared
        .iter()
        .map(|(p, why)| json!({"process": p, "reason": why}))
        .collect()
}

fn control(method: &str, id: &str) -> Call {
    Call::write(PACKAGE_CONTROL, method)
        .version(1)
        .arg("id", id)
        .timeout(180)
}

fn release(ctx: &Ctx, file: &Path, origin: &str) -> Result<Outcome> {
    let Some(mut record) = Record::load(file)? else {
        return Err(Error::failed(
            "nothing is recorded as frozen or stopped from this computer",
        ));
    };
    record.check_nas(origin, &ctx.config.nas.origins)?;
    let names: Vec<String> = record
        .processes
        .iter()
        .map(|p| format!("{} {}", p.pid, p.exe))
        .chain(record.packages.iter().cloned())
        .collect();
    ctx.confirm(&format!(
        "Let these go on: {}? If they are the malware, they continue to encrypt.",
        safe(&names.join(", "))
    ))?;
    let mut text = String::new();
    let mut done = Vec::new();
    if !record.processes.is_empty() {
        done = signal(ctx, &record.processes.clone(), &record.boot.clone(), false);
        record.forget(&done, &["continued", "gone", "changed", "refused"]);
        record.save(file)?;
    }
    for s in &done {
        text += &format!("{}  {} {}\n", safe(&s.result), s.pid, safe(&s.exe));
    }
    let mut started = Vec::new();
    for id in record.packages.clone() {
        let result = ctx
            .dsm
            .call(&control("start", &id))
            .and_then(|_| state::wait_package(&*ctx.dsm, &id, true));
        match result {
            Ok(()) => {
                text += &format!("started  {}\n", safe(&id));
                record.packages.retain(|p| *p != id);
                record.save(file)?;
                started.push(id);
            }
            Err(e) => text += &format!("FAILED  start {}: {}\n", safe(&id), safe(&e.to_string())),
        }
    }
    let left = !record.is_empty();
    if left {
        text += "The rest stays recorded; run the command again.\n";
    }
    let data = json!({"results": done, "packages": started, "left": record});
    Ok(Outcome::new(data, text).with_exit(left.into()))
}

#[cfg(test)]
mod tests;
