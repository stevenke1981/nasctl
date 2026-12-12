//! `nasctl inventory`: shared folders, packages, users, containers and scheduled tasks.
//! Each list is read on its own; one that cannot be read is shown as such.
use super::finding::{Finding, Level, unreadable, verdict, worst};
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::model::advisories::{self, State, Verdict};
use crate::model::{list, number, packages, system::SystemInfo, text};
use crate::outcome::{Outcome, safe, table};
use serde_json::{Value, json};

#[derive(Debug, clap::Args)]
pub struct Args {}

/// DSM puts `additional` fields in the item or under `additional`.
fn extra<'a>(v: &'a Value, key: &str) -> &'a Value {
    if v[key].is_null() {
        &v["additional"][key]
    } else {
        &v[key]
    }
}

fn flag(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.as_str() {
            "true" | "yes" => Some(true),
            "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn shares(ctx: &Ctx) -> Result<Vec<Value>> {
    let v = ctx
        .dsm
        .call(&Call::read("SYNO.FileStation.List", "list_share").version(2))?;
    Ok(list(&v, "shares")
        .iter()
        .map(|s| json!({"name": text(s, "name"), "path": text(s, "path")}))
        .collect())
}

fn users(ctx: &Ctx) -> Result<Vec<Value>> {
    let call = Call::read("SYNO.Core.User", "list")
        .version(1)
        .arg("type", "local")
        .arg("offset", 0)
        .arg("limit", -1)
        .arg("additional", json!(["expired", "2fa_status"]));
    let v = ctx.dsm.call(&call)?;
    Ok(list(&v, "users")
        .iter()
        .map(|u| {
            let state = match extra(u, "expired").as_str().map(str::trim) {
                Some("normal") => "active".to_string(),
                Some("now") => "disabled".to_string(),
                Some(other) if !other.is_empty() => format!("expires {other}"),
                _ => "unknown".to_string(),
            };
            json!({"name": text(u, "name"), "state": state,
                   "two_step": flag(extra(u, "2fa_status"))})
        })
        .collect())
}

fn containers(ctx: &Ctx) -> Result<Vec<Value>> {
    let call = Call::read("SYNO.Docker.Container", "list")
        .arg("limit", -1)
        .arg("offset", 0)
        .arg("type", "all");
    let v = ctx.dsm.call(&call)?;
    Ok(list(&v, "containers")
        .iter()
        .map(|c| {
            let status = Some(text(c, "status"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| text(c, "state"));
            json!({"name": text(c, "name"), "image": text(c, "image"), "status": status})
        })
        .collect())
}

fn tasks(ctx: &Ctx) -> Result<Vec<Value>> {
    let call = Call::read("SYNO.Core.TaskScheduler", "list")
        .version(3)
        .arg("offset", 0)
        .arg("limit", -1);
    let v = ctx.dsm.call(&call)?;
    Ok(list(&v, "tasks")
        .iter()
        .map(|t| {
            json!({"id": number(t, "id"), "name": text(t, "name"), "owner": text(t, "owner"),
                   "type": text(t, "type"), "enabled": flag(&t["enable"])})
        })
        .collect())
}

/// What a section looks like in the result: its items, or why there are none.
enum Section {
    Items(Vec<Value>),
    Absent(String),
    Unreadable(Error),
}

fn section(r: Result<Vec<Value>>, absent: &str) -> Section {
    match r {
        Ok(v) => Section::Items(v),
        Err(e) if e.is_unsupported() => Section::Absent(absent.to_string()),
        Err(e) => Section::Unreadable(e),
    }
}

impl Section {
    fn json(&self) -> Value {
        match self {
            Section::Items(v) => json!({"items": v}),
            Section::Absent(why) => json!({"absent": why}),
            Section::Unreadable(e) => json!({"unreadable": e.to_string()}),
        }
    }
    fn text(&self, title: &str, header: &[&str], row: impl Fn(&Value) -> Vec<String>) -> String {
        match self {
            Section::Items(items) => {
                let mut rows = vec![header.iter().map(|h| h.to_string()).collect::<Vec<_>>()];
                rows.extend(items.iter().map(row));
                format!(
                    "{title} ({})\n{}\n",
                    items.len(),
                    if items.is_empty() {
                        "  none\n".into()
                    } else {
                        table(&rows)
                    }
                )
            }
            Section::Absent(why) => format!("{title}\n  not available: {why}\n\n"),
            Section::Unreadable(e) => {
                format!("{title}\n  UNREADABLE: {}\n\n", safe(&e.to_string()))
            }
        }
    }
}

fn cell(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(s) => s.clone(),
        Value::Null => "?".into(),
        other => other.to_string(),
    }
}

fn yes_no(v: &Value, k: &str) -> String {
    match v[k].as_bool() {
        Some(true) => "yes".into(),
        Some(false) => "no".into(),
        None => "unknown".into(),
    }
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let shares = section(shares(ctx), "File Station is not available");
    let users = section(users(ctx), "no local user list");
    let containers = section(containers(ctx), "Container Manager is not installed");
    let tasks = section(tasks(ctx), "no Task Scheduler");
    let mut findings: Vec<Finding> = Vec::new();
    for (name, s) in [
        ("shared folders", &shares),
        ("users", &users),
        ("scheduled tasks", &tasks),
    ] {
        if let Section::Unreadable(e) = s {
            findings.push(unreadable("inventory", name, e));
        }
    }
    if let Section::Unreadable(e) = &containers {
        findings.push(unreadable("inventory", "containers", e));
    }

    // Packages, each with the advisories that name it.
    let version = SystemInfo::load(ctx.dsm.as_ref())
        .ok()
        .and_then(|i| i.version);
    let pkgs = packages::load(ctx.dsm.as_ref());
    let (pkg_json, pkg_text) = match &pkgs {
        Err(e) if e.is_unsupported() => (
            json!({"absent": "no package center"}),
            "Packages\n  not available\n\n".to_string(),
        ),
        Err(e) => {
            findings.push(unreadable("inventory", "packages", e));
            (
                json!({"unreadable": e.to_string()}),
                format!("Packages\n  UNREADABLE: {}\n\n", safe(&e.to_string())),
            )
        }
        Ok(list) => {
            if version.is_none() && !list.is_empty() {
                findings.push(Finding::new(
                    Level::Unreadable,
                    "inventory",
                    "package advisories",
                    "the DSM version could not be read, so no package was checked against advisories",
                ));
            }
            let mut items = Vec::new();
            let mut rows = vec![
                ["PACKAGE", "VERSION", "STATUS", "STOPPABLE", "ADVISORY"]
                    .map(String::from)
                    .to_vec(),
            ];
            for p in list {
                let verdicts: Vec<Verdict> =
                    version.map_or(Vec::new(), |v| advisories::package(&p.id, &p.version, &v));
                let state = advisories::overall(&verdicts);
                let advice = if verdicts.is_empty() {
                    "none tracked".to_string()
                } else {
                    format!(
                        "{state:?}: {}",
                        verdicts
                            .iter()
                            .map(|v| v.advisory)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                if !verdicts.is_empty() {
                    let level = match state {
                        State::Vulnerable | State::NoFix => Level::Failure,
                        State::Unknown => Level::Warning,
                        State::Patched | State::NotAffected => Level::Ok,
                    };
                    findings.push(Finding::new(level, "package", p.id.clone(), advice.clone()));
                }
                rows.push(vec![
                    p.id.clone(),
                    p.version.clone(),
                    if p.status.is_empty() {
                        "?".into()
                    } else {
                        p.status.clone()
                    },
                    p.startable.map_or("?".into(), |s| {
                        if s {
                            "yes".into()
                        } else {
                            "no (part of DSM)".into()
                        }
                    }),
                    advice,
                ]);
                items.push(json!({"package": p, "advisories": verdicts}));
            }
            (
                json!({"items": items}),
                format!("Packages ({})\n{}\n", list.len(), table(&rows)),
            )
        }
    };

    let two_step = |s: &Section| match s {
        Section::Items(u) => {
            let active: Vec<&Value> = u.iter().filter(|x| x["state"] == "active").collect();
            let without = active.iter().filter(|x| x["two_step"] != true).count();
            Some((active.len(), without))
        }
        _ => None,
    };
    if let Some((active, without)) = two_step(&users).filter(|(_, w)| *w > 0) {
        findings.push(Finding::new(
            Level::Note,
            "user",
            "2-step verification",
            format!("{without} of {active} active accounts have no 2-step verification (or DSM did not say)"),
        ));
    }

    let mut text = String::new();
    text += &shares.text("Shared folders", &["NAME", "PATH"], |s| {
        vec![cell(s, "name"), cell(s, "path")]
    });
    text += &pkg_text;
    text += &users.text("Users", &["NAME", "STATE", "2-STEP"], |u| {
        vec![cell(u, "name"), cell(u, "state"), yes_no(u, "two_step")]
    });
    text += &containers.text("Containers", &["NAME", "IMAGE", "STATUS"], |c| {
        vec![cell(c, "name"), cell(c, "image"), cell(c, "status")]
    });
    text += &tasks.text(
        "Scheduled tasks",
        &["ID", "NAME", "OWNER", "ENABLED"],
        |t| {
            vec![
                cell(t, "id"),
                cell(t, "name"),
                cell(t, "owner"),
                yes_no(t, "enabled"),
            ]
        },
    );
    for f in findings.iter().filter(|f| f.level.needs_attention()) {
        text += &format!(
            "{}: {} {}: {}\n",
            f.level.label(),
            f.area,
            safe(&f.subject),
            safe(&f.detail)
        );
    }
    let level = if findings.is_empty() {
        Level::Ok
    } else {
        worst(&findings)
    };
    Ok(Outcome::new(
        json!({"level": level, "verdict": verdict(level), "shares": shares.json(),
               "packages": pkg_json, "users": users.json(), "containers": containers.json(),
               "tasks": tasks.json(), "findings": findings}),
        text,
    )
    .with_exit(level.exit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    fn dsm() -> FakeDsm {
        FakeDsm::new()
            .on(
                "SYNO.Core.System",
                "info",
                json!({"firmware_ver": "7.2.1-69057-5"}),
            )
            .on(
                "SYNO.FileStation.List",
                "list_share",
                json!({"shares": [{"name": "docs\u{1b}[31m", "path": "/docs"}]}),
            )
            .on(
                "SYNO.Core.Package",
                "list",
                json!({"packages": [
                {"id": "Docker", "name": "Container Manager", "version": "1.0",
                 "additional": {"status": "running", "startable": true}}]}),
            )
            .on(
                "SYNO.Core.User",
                "list",
                json!({"users": [
                {"name": "admin", "expired": "normal", "2fa_status": true},
                {"name": "kim", "expired": "now", "2fa_status": false},
                {"name": "lee", "expired": "normal", "2fa_status": false}]}),
            )
            .on(
                "SYNO.Docker.Container",
                "list",
                json!({"containers": [{"name": "web", "image": "nginx", "status": "running"}]}),
            )
            .on(
                "SYNO.Core.TaskScheduler",
                "list",
                json!({"tasks": [{"id": 3, "name": "backup", "owner": "root", "enable": true}]}),
            )
    }

    #[test]
    fn lists_everything_and_does_not_let_names_move_the_cursor() {
        let d = dsm();
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert!(!o.text.contains('\u{1b}'), "{:?}", o.text);
        assert_eq!(o.data["shares"]["items"][0]["name"], "docs\u{1b}[31m");
        assert!(o.text.contains("Container Manager") || o.text.contains("Docker"));
        assert!(
            o.text.contains("1 of 2 active accounts")
                || o.data["findings"].to_string().contains("1 of 2")
        );
        assert_eq!(o.data["users"]["items"][1]["state"], "disabled");
        assert_eq!(o.data["tasks"]["items"][0]["owner"], "root");
        assert!(d.writes().is_empty());
        let call = d
            .calls()
            .into_iter()
            .find(|c| c.api == "SYNO.Core.User")
            .unwrap();
        assert_eq!(call.params["limit"], -1);
        assert_eq!(call.params["additional"], json!(["expired", "2fa_status"]));
    }

    #[test]
    fn a_section_that_fails_is_marked_and_the_rest_stays() {
        let d =
            dsm()
                .fails("SYNO.Core.User", "list", 105)
                .fails("SYNO.Docker.Container", "list", 102);
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.contains("UNREADABLE"), "{}", o.text);
        assert!(
            o.text
                .contains("not available: Container Manager is not installed")
        );
        assert!(
            o.data["users"]["unreadable"]
                .as_str()
                .unwrap()
                .contains("105")
        );
        assert_eq!(
            o.data["containers"]["absent"],
            "Container Manager is not installed"
        );
        assert_eq!(o.data["shares"]["items"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn an_unreadable_dsm_version_means_packages_were_not_checked() {
        let d = dsm().fails("SYNO.Core.System", "info", 105);
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert!(
            o.data["findings"]
                .to_string()
                .contains("no package was checked")
        );
    }
}
