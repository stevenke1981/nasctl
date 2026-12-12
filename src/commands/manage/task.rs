use super::{read_script, secrets};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{number, text};
use crate::outcome::{Outcome, safe, table};
use crate::root::scheduler::{self, RESERVED, Schedule, Task};
use serde_json::{Value, json};
use std::path::PathBuf;

/// A task is named by its name or, where two have the same one, by its number.
#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// List all scheduled tasks
    List,
    /// Create a task that runs a script as root
    #[command(group = clap::ArgGroup::new("when").required(true))]
    Create {
        name: String,
        /// `/bin/sh` script of at most about 5 KB; every administrator can read it
        #[arg(long, value_name = "FILE")]
        script: PathBuf,
        /// Every day at this time
        #[arg(long, group = "when", value_name = "HH:MM", value_parser = daily)]
        daily: Option<Schedule>,
        /// All day long, every 1, 5, 10, 15, 20 or 30 minutes
        #[arg(long, group = "when", value_name = "MINUTES", value_parser = every)]
        every: Option<Schedule>,
    },
    /// Start a task now
    Run { task: String },
    /// Let a task run on its schedule again
    Enable { task: String },
    /// Keep a task but do not run it any more
    Disable { task: String },
    /// Delete a task
    Delete { task: String },
}

fn daily(text: &str) -> Result<Schedule, String> {
    let two = |s: &str, max: u8| {
        let digits = (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        s.parse().ok().filter(|n| digits && *n <= max)
    };
    text.split_once(':')
        .and_then(|(h, m)| {
            Some(Schedule::Daily {
                hour: two(h, 23)?,
                minute: two(m, 59).filter(|_| m.len() == 2)?,
            })
        })
        .ok_or_else(|| "expected a time such as 03:30".into())
}

/// The intervals DSM's own form offers.
fn every(text: &str) -> Result<Schedule, String> {
    match text.parse() {
        Ok(n @ (1 | 5 | 10 | 15 | 20 | 30)) => Ok(Schedule::EveryMinutes(n)),
        _ => Err("expected 1, 5, 10, 15, 20 or 30".into()),
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    match &args.command {
        Command::List => list(dsm),
        Command::Create {
            name,
            script,
            daily,
            every,
        } => {
            let schedule = daily
                .or(*every)
                .ok_or_else(|| Error::Usage("--daily or --every is needed".into()))?;
            create(ctx, name, &read_script(script)?, schedule)
        }
        Command::Run { task } => {
            let task = find(dsm, task)?;
            not_ours(&task.name)?;
            ctx.confirm(&format!("Run {} now?", describe(&task)))?;
            scheduler::run(dsm, task.id, &task.real_owner)?;
            // DSM starts it in the background and has no call that waits for it.
            let text = format!(
                "{} was started; its result is in DSM's Task Scheduler\n",
                describe(&task)
            );
            Ok(Outcome::new(json!({"started": task}), text))
        }
        Command::Enable { task } => enable(dsm, task, true),
        Command::Disable { task } => enable(dsm, task, false),
        Command::Delete { task } => {
            let task = find(dsm, task)?;
            ctx.confirm(&format!("Delete {}?", describe(&task)))?;
            scheduler::delete(dsm, task.id, &task.real_owner)?;
            let text = format!("deleted {}\n", describe(&task));
            Ok(Outcome::new(json!({"deleted": task}), text))
        }
    }
}

fn describe(task: &Task) -> String {
    format!(
        "task {} ({}, runs as {})",
        safe(&task.name),
        task.id,
        safe(&task.owner)
    )
}

fn not_ours(name: &str) -> Result<()> {
    if name.trim().to_lowercase().starts_with(RESERVED) {
        return Err(Error::Usage(format!(
            "names that start with {RESERVED} belong to temporary tasks of nasctl"
        )));
    }
    Ok(())
}

fn list(dsm: &dyn Dsm) -> Result<Outcome> {
    let tasks = scheduler::tasks(dsm)?;
    let mut rows = vec![
        ["ID", "ON", "RUNS AS", "TYPE", "NEXT RUN", "NAME"]
            .map(String::from)
            .to_vec(),
    ];
    rows.extend(tasks.iter().map(|t| {
        vec![
            t.id.to_string(),
            if t.enabled { "yes" } else { "no" }.into(),
            t.owner.clone(),
            t.kind.clone(),
            t.next_run.clone(),
            t.name.clone(),
        ]
    }));
    Ok(Outcome::new(json!({"tasks": tasks}), table(&rows)))
}

/// The one task with this name or number. Anything else is an error, because the next step may
/// be to delete it.
fn find(dsm: &dyn Dsm, wanted: &str) -> Result<Task> {
    let id: Option<u64> = wanted.parse().ok();
    let mut found: Vec<Task> = scheduler::tasks(dsm)?
        .into_iter()
        .filter(|t| t.name == wanted || Some(t.id) == id)
        .collect();
    match found.len() {
        0 => Err(Error::failed(format!("there is no task {}", safe(wanted)))),
        1 => Ok(found.remove(0)),
        _ => {
            let all: Vec<String> = found.iter().map(describe).collect();
            Err(Error::Usage(format!(
                "{} means more than one task, use the number: {}",
                safe(wanted),
                all.join(", ")
            )))
        }
    }
}

fn enable(dsm: &dyn Dsm, wanted: &str, enable: bool) -> Result<Outcome> {
    let mut task = find(dsm, wanted)?;
    if enable {
        not_ours(&task.name)?;
    }
    if task.enabled != enable {
        scheduler::set_enabled(dsm, &task, enable)?;
        task.enabled = enable;
    }
    let state = if enable { "enabled" } else { "disabled" };
    let text = format!("{} is {state}\n", describe(&task));
    Ok(Outcome::new(json!({"task": task}), text))
}

fn create(ctx: &Ctx, name: &str, script: &str, schedule: Schedule) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(Error::Usage("the task needs a name".into()));
    }
    not_ours(name)?;
    if scheduler::tasks(dsm)?.iter().any(|t| t.name == name) {
        return Err(Error::failed(format!(
            "there is already a task {}",
            safe(name)
        )));
    }
    let when = match schedule {
        Schedule::Daily { hour, minute } => format!("every day at {hour:02}:{minute:02}"),
        Schedule::EveryMinutes(n) => format!("every {n} minutes"),
    };
    let warning = match secrets::lines(script).first() {
        Some(n) => format!(
            "Line {n} seems to contain a password, token or key, and every administrator can read \
             the script in Task Scheduler. "
        ),
        None => String::new(),
    };
    ctx.confirm(&format!(
        "{warning}Create task {} that runs the script as root {when}?",
        safe(name)
    ))?;
    let token = dsm.confirm_token()?;
    let id = match scheduler::create(dsm, &token, name, script, schedule, true)? {
        Some(id) => id,
        None => find(dsm, name)?.id,
    };
    verify(dsm, id, name, script, schedule)?;
    let text = format!("task {} ({id}) runs as root {when}\n", safe(name));
    Ok(Outcome::new(json!({"id": id, "name": name}), text))
}

/// Compares what DSM stored.
fn verify(dsm: &dyn Dsm, id: u64, name: &str, script: &str, schedule: Schedule) -> Result<()> {
    let call = Call::read("SYNO.Core.TaskScheduler", "get")
        .version(4)
        .arg("id", id)
        .arg("real_owner", "root");
    let bad = |what: &str| {
        Error::failed(format!(
            "task {} ({id}) was created, but {what}; check it in DSM's Task Scheduler",
            safe(name)
        ))
    };
    let stored = dsm
        .call(&call)
        .map_err(|e| bad(&format!("cannot be read back ({e})")))?;
    let wanted = schedule.json();
    let same = |key: &str| number(&stored["schedule"], key) == number(&wanted, key);
    if !["hour", "minute", "repeat_min"].iter().all(|k| same(k)) {
        return Err(bad("has another schedule"));
    }
    let lines = |s: &str| s.trim().replace("\r\n", "\n");
    let stored_script = match &stored["extra"] {
        Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
        v => v.clone(),
    };
    if lines(stored_script["script"].as_str().unwrap_or_default()) != lines(script) {
        return Err(bad("has another script"));
    }
    if stored["enable"] != true || text(&stored, "owner") != "root" {
        return Err(bad("is not enabled for root"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    fn nas() -> FakeDsm {
        let mut tasks = json!([
            {"id": 1, "name": "backup", "owner": "root", "real_owner": "root", "enable": true},
            {"id": 2, "name": "twin", "owner": "root", "enable": true},
            {"id": 3, "name": "twin", "owner": "ops", "enable": false},
            {"id": 4, "name": "1", "owner": "ops", "enable": true},
            {"id": 5, "name": "nasctl-audit-00ff", "owner": "root", "enable": false},
        ]);
        FakeDsm::new().handle(move |c| {
            let all = tasks.as_array_mut().unwrap();
            Some(Ok(match c.method.as_str() {
                "list" => json!({ "tasks": all }),
                "create" => {
                    let extra: Value =
                        serde_json::from_str(c.params["extra"].as_str().unwrap()).unwrap();
                    let schedule: Value =
                        serde_json::from_str(c.params["schedule"].as_str().unwrap()).unwrap();
                    all.push(json!({"id": 9, "name": c.params["name"], "owner": "root",
                        "enable": true, "extra": extra, "schedule": schedule}));
                    json!({"id": 9})
                }
                "get" => all.iter().find(|t| t["id"] == c.params["id"])?.clone(),
                "delete" => {
                    all.retain(|t| t["id"] != c.params["tasks"][0]["id"]);
                    Value::Null
                }
                "set_enable" => {
                    let status = &c.params["status"][0];
                    let task = all.iter_mut().find(|t| t["id"] == status["id"])?;
                    task["enable"] = status["enable"].clone();
                    Value::Null
                }
                "run" => Value::Null,
                _ => return None,
            }))
        })
    }

    fn exec(ctx: &Ctx, words: &[&str]) -> Result<Outcome> {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([&["nasctl", "task"], words].concat())
            .map_err(|e| Error::Usage(e.to_string()))?;
        crate::commands::run(ctx, &cli.command)
    }

    #[test]
    fn changes_need_confirmation() {
        let dsm = nas();
        let ctx = dsm.ctx();
        for words in [["delete", "backup"], ["run", "backup"]] {
            assert_eq!(exec(&ctx, &words).unwrap_err().exit_code(), 3);
        }
        assert!(dsm.writes().is_empty());
    }

    #[test]
    fn an_ambiguous_task_is_an_error() {
        let dsm = nas();
        let mut ctx = dsm.ctx();
        ctx.yes = true;
        for (name, code) in [("twin", 2), ("1", 2), ("gone", 1)] {
            let e = exec(&ctx, &["delete", name]).unwrap_err();
            assert_eq!(e.exit_code(), code, "{e}");
        }
        assert!(dsm.writes().is_empty());
        exec(&ctx, &["delete", "3"]).unwrap();
        let reference = json!([{"id": 3, "real_owner": "ops"}]);
        assert_eq!(dsm.writes()[0].params["tasks"], reference);
        exec(&ctx, &["disable", "backup"]).unwrap();
        exec(&ctx, &["disable", "backup"]).unwrap();
        assert_eq!(dsm.writes().len(), 2);
    }

    #[test]
    fn creating_a_task() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("s");
        std::fs::write(&file, "id\nTOKEN=abc\n").unwrap();
        let file = file.to_str().unwrap();
        let dsm = nas();
        let mut ctx = dsm.ctx();
        let words = ["create", "new", "--script", file, "--daily", "03:30"];
        let e = exec(&ctx, &words).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert!(e.to_string().contains("Line 2"), "{e}");
        ctx.yes = true;
        for name in ["nasctl-x", "backup", " "] {
            let words = ["create", name, "--script", file, "--every", "5"];
            assert!(exec(&ctx, &words).is_err(), "{name}");
        }
        assert!(dsm.writes().is_empty());
        exec(&ctx, &words).unwrap();
        let create = &dsm.writes()[0];
        let schedule: Value =
            serde_json::from_str(create.params["schedule"].as_str().unwrap()).unwrap();
        assert_eq!(
            (&schedule["hour"], &schedule["minute"]),
            (&json!(3), &json!(30))
        );
        assert_eq!(create.params["enable"], true);
    }

    #[test]
    fn schedules() {
        assert!(daily("24:00").is_err() && daily("3:5").is_err() && daily("+3:05").is_err());
        assert_eq!(daily("3:05"), Ok(Schedule::Daily { hour: 3, minute: 5 }));
        assert!(every("7").is_err());
        let ctx = nas().ctx();
        assert_eq!(
            exec(&ctx, &["create", "x", "--script", "f"])
                .unwrap_err()
                .exit_code(),
            2
        );
    }

    #[test]
    fn temporary_tasks_are_not_started() {
        let dsm = nas();
        let mut ctx = dsm.ctx();
        ctx.yes = true;
        for verb in ["run", "enable"] {
            assert!(exec(&ctx, &[verb, "nasctl-audit-00ff"]).is_err());
        }
        assert!(dsm.writes().is_empty());
        exec(&ctx, &["delete", "nasctl-audit-00ff"]).unwrap();
    }
}
