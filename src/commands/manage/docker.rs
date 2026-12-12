use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, number, text};
use crate::outcome::{Outcome, safe, table};
use serde::Serialize;
use serde_json::{Value, json};

mod compose;
pub mod project;
#[cfg(test)]
mod tests;

/// Containers and projects of Container Manager.
#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// List all containers with their CPU and memory use
    Ps,
    /// List the images
    Images,
    /// Show the newest log lines of a container, oldest first
    Logs {
        name: String,
        #[arg(long, default_value_t = 100, value_name = "N",
              value_parser = clap::value_parser!(u32).range(1..=5000))]
        lines: u32,
    },
    /// List the compose projects
    Projects,
    /// Show, create, build, start, stop or delete a compose project
    Project(project::Args),
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    match &args.command {
        Command::Ps => ps(dsm),
        Command::Images => images(dsm),
        Command::Logs { name, lines } => logs(dsm, name, *lines),
        Command::Projects => project::list_all(dsm),
        Command::Project(a) => project::run(ctx, a),
    }
    .map_err(|e| {
        let docker = matches!(&e, Error::Dsm { api, .. } if api.starts_with("SYNO.Docker."));
        if docker && e.is_unsupported() {
            Error::failed(format!(
                "Container Manager is not installed or not running ({e})"
            ))
        } else {
            e
        }
    })
}

fn read(api: &str, method: &str) -> Call {
    Call::read(format!("SYNO.Docker.{api}"), method).version(1)
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Only these fields: the full record contains the environment, and with it passwords.
#[derive(Debug, Serialize)]
struct Container {
    name: String,
    image: String,
    status: String,
    cpu_percent: Option<f64>,
    memory: Option<u64>,
}

fn ps(dsm: &dyn Dsm) -> Result<Outcome> {
    let call = read("Container", "list")
        .arg("limit", -1)
        .arg("offset", 0)
        .arg("type", "all");
    let answer = dsm.call(&call)?;
    // The list is useful without the numbers.
    let (usage, problem) = match dsm.call(&read("Container.Resource", "get")) {
        Ok(v) => (v, None),
        Err(e) => (Value::Null, Some(e.to_string())),
    };
    let resources = list(&usage, "resources");
    let containers: Vec<Container> = list(&answer, "containers")
        .iter()
        .map(|c| {
            let name = text(c, "name");
            let used = resources.iter().find(|r| text(r, "name") == name);
            Container {
                image: text(c, "image"),
                status: text(c, "status"),
                cpu_percent: used.and_then(|r| r["cpu"].as_f64()),
                memory: used.and_then(|r| number(r, "memory")),
                name,
            }
        })
        .collect();
    let mut rows = vec![
        ["NAME", "STATUS", "CPU", "MEMORY", "IMAGE"]
            .map(String::from)
            .to_vec(),
    ];
    rows.extend(containers.iter().map(|c| {
        vec![
            c.name.clone(),
            c.status.clone(),
            c.cpu_percent.map_or("-".into(), |p| format!("{p:.1} %")),
            c.memory.map_or("-".into(), mib),
            c.image.clone(),
        ]
    }));
    let mut shown = table(&rows);
    if let Some(p) = &problem {
        shown += &format!("CPU and memory are unreadable: {}\n", safe(p));
    }
    let data = json!({"containers": containers, "usage_unreadable": problem});
    Ok(Outcome::new(data, shown))
}

fn images(dsm: &dyn Dsm) -> Result<Outcome> {
    let call = read("Image", "list")
        .arg("limit", -1)
        .arg("offset", 0)
        .arg("show_dsm", false);
    let answer = dsm.call(&call)?;
    let mut rows = vec![["IMAGE", "TAGS", "SIZE"].map(String::from).to_vec()];
    let mut data = vec![];
    for i in list(&answer, "images") {
        let tags: Vec<&str> = list(i, "tags").iter().filter_map(Value::as_str).collect();
        let size = number(i, "size");
        let name = text(i, "repository");
        rows.push(vec![
            name.clone(),
            tags.join(", "),
            size.map_or("?".into(), mib),
        ]);
        data.push(json!({"repository": name, "tags": tags, "size": size}));
    }
    Ok(Outcome::new(json!({ "images": data }), table(&rows)))
}

fn logs(dsm: &dyn Dsm, name: &str, lines: u32) -> Result<Outcome> {
    let call = read("Container.Log", "get")
        .arg("name", name)
        .arg("from", "")
        .arg("to", "")
        .arg("level", "")
        .arg("keyword", "")
        .arg("sort_dir", "DESC")
        .arg("offset", 0)
        .arg("limit", lines);
    let answer = dsm.call(&call)?;
    let mut data = vec![];
    let mut shown = String::new();
    for l in list(&answer, "logs").iter().rev() {
        let (time, stream) = (text(l, "created"), text(l, "stream"));
        let line = l["text"].as_str().unwrap_or_default();
        shown += &format!("{} {}", safe(&time), super::safe_lines(line.trim_end()));
        if !shown.ends_with('\n') {
            shown.push('\n');
        }
        data.push(json!({"time": time, "stream": stream, "text": line}));
    }
    Ok(Outcome::new(json!({"name": name, "logs": data}), shown))
}
