//! Task Scheduler calls that the root runner and `nasctl task` share.
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, number, text};
use crate::secret::Secret;
use serde::Serialize;
use serde_json::{Value, json};

/// Names of temporary tasks start with this.
pub const RESERVED: &str = "nasctl-";
/// DSM's answer to a task script that is too long.
const TOO_LONG: i64 = 4803;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Task {
    pub id: u64,
    pub name: String,
    pub owner: String,
    /// The account DSM files the task under; every call about the task must repeat it.
    pub real_owner: String,
    pub kind: String,
    pub enabled: bool,
    pub next_run: String,
}

pub fn tasks(dsm: &dyn Dsm) -> Result<Vec<Task>> {
    let call = Call::read("SYNO.Core.TaskScheduler", "list")
        .version(3)
        .arg("offset", 0)
        .arg("limit", -1)
        .arg("sort_by", "name")
        .arg("sort_direction", "ASC");
    let answer = dsm.call(&call)?;
    if !answer["tasks"].is_array() {
        return Err(Error::failed("DSM's task list is not readable"));
    }
    let parse = |t: &Value| {
        let owner = text(t, "owner");
        let real = text(t, "real_owner");
        Some(Task {
            id: number(t, "id")?,
            name: t["name"].as_str().unwrap_or_default().to_string(),
            real_owner: if real.is_empty() { owner.clone() } else { real },
            owner,
            kind: text(t, "type"),
            enabled: t["enable"] == true,
            next_run: text(t, "next_trigger_time"),
        })
    };
    Ok(list(&answer, "tasks").iter().filter_map(parse).collect())
}

/// When a task runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schedule {
    Daily { hour: u8, minute: u8 },
    EveryMinutes(u8),
}

impl Schedule {
    pub fn json(self) -> Value {
        let (hour, minute, repeat, last) = match self {
            Schedule::Daily { hour, minute } => (hour, minute, 0, hour),
            Schedule::EveryMinutes(n) => (0, 0, n, 23),
        };
        json!({
            "date_type": 0,
            "week_day": "0,1,2,3,4,5,6",
            "hour": hour,
            "minute": minute,
            "repeat_hour": 0,
            "repeat_min": repeat,
            "last_work_hour": last,
            "repeat_date": 1001,
            "monthly_week": "[]",
        })
    }
}

/// Creates a root task and returns its id if DSM names it.
pub fn create(
    dsm: &dyn Dsm,
    token: &Secret,
    name: &str,
    script: &str,
    schedule: Schedule,
    enable: bool,
) -> Result<Option<u64>> {
    let extra = json!({
        "script": script,
        "notify_enable": false,
        "notify_mail": "",
        "notify_if_error": false,
    });
    let call = Call::write("SYNO.Core.TaskScheduler.Root", "create")
        .version(4)
        .arg("name", name)
        .arg("owner", "root")
        .arg("real_owner", "root")
        .arg("enable", enable)
        .arg("type", "script")
        .arg("schedule", schedule.json().to_string())
        .arg("extra", extra.to_string())
        .arg("SynoConfirmPWToken", token.expose());
    match dsm.call(&call) {
        Ok(v) => Ok(number(&v, "id")),
        Err(Error::Dsm { code: TOO_LONG, .. }) => Err(Error::failed(format!(
            "the script is too long for DSM's Task Scheduler ({} bytes; the limit is about 5000). \
             Put it in a file on the NAS that only root can change and let the task run that file",
            script.len()
        ))),
        Err(e) => Err(e),
    }
}

fn reference(id: u64, real_owner: &str) -> Value {
    json!([{"id": id, "real_owner": real_owner}])
}

pub fn run(dsm: &dyn Dsm, id: u64, real_owner: &str) -> Result<()> {
    // Version 1 answers success and does nothing.
    let call = Call::write("SYNO.Core.TaskScheduler", "run")
        .version(2)
        .arg("tasks", reference(id, real_owner));
    dsm.call(&call).map(drop)
}

/// Deletes a task and checks that it is gone.
pub fn delete(dsm: &dyn Dsm, id: u64, real_owner: &str) -> Result<()> {
    let call = Call::write("SYNO.Core.TaskScheduler", "delete")
        .version(2)
        .arg("tasks", reference(id, real_owner));
    dsm.call(&call)?;
    if tasks(dsm)?.iter().any(|t| t.id == id) {
        return Err(Error::failed(format!(
            "DSM reported success, but task {id} still exists"
        )));
    }
    Ok(())
}

pub fn set_enabled(dsm: &dyn Dsm, task: &Task, enable: bool) -> Result<()> {
    let call = Call::write("SYNO.Core.TaskScheduler", "set_enable")
        .version(2)
        .arg(
            "status",
            json!([{"id": task.id, "real_owner": task.real_owner, "enable": enable}]),
        );
    dsm.call(&call)?;
    match tasks(dsm)?.iter().find(|t| t.id == task.id) {
        Some(t) if t.enabled == enable => Ok(()),
        Some(_) => Err(Error::failed(
            "DSM reported success, but the task did not change",
        )),
        None => Err(Error::failed("the task no longer exists")),
    }
}
