use super::compose::{self, Mount};
use super::read;
use crate::commands::manage::{safe_lines, secrets};
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::files;
use crate::model::{list, text};
use crate::outcome::{Outcome, safe, table};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

const COMPOSE_NAMES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
];

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Show a project and its compose file
    Get {
        name: String,
        /// Also show values that look like passwords, tokens or keys
        #[arg(long)]
        show_secrets: bool,
    },
    /// Create a project from a compose file; it is not started yet
    Create {
        name: String,
        /// Compose file on this computer
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Project folder on the NAS, e.g. `/docker/app`
        #[arg(long, value_name = "PATH")]
        folder: String,
    },
    /// Build the images, then create and start the containers again
    Build { name: String },
    /// Start the containers
    Start { name: String },
    /// Stop the containers
    Stop { name: String },
    /// Delete a project and its containers; the folder stays
    Delete { name: String },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    match &args.command {
        Command::Get { name, show_secrets } => get(dsm, name, *show_secrets),
        Command::Create { name, file, folder } => create(ctx, name, file, folder),
        Command::Build { name } => build(ctx, name),
        Command::Start { name } => stream(dsm, &find(dsm, name)?, "start_stream"),
        Command::Stop { name } => stream(dsm, &find(dsm, name)?, "stop_stream"),
        Command::Delete { name } => delete(ctx, name),
    }
}

#[derive(Debug, Clone, Serialize)]
struct Project {
    id: String,
    name: String,
    status: String,
    /// File Station path.
    folder: String,
    #[serde(skip)]
    real_folder: String,
    containers: usize,
}

fn parse(id: &str, v: &Value) -> Project {
    let own = text(v, "id");
    Project {
        id: if own.is_empty() { id.into() } else { own },
        name: text(v, "name"),
        status: text(v, "status"),
        folder: text(v, "share_path"),
        real_folder: text(v, "path"),
        containers: list(v, "containerIds").len(),
    }
}

fn projects(dsm: &dyn Dsm) -> Result<Vec<Project>> {
    let answer = dsm.call(&read("Project", "list"))?;
    let mut all: Vec<Project> = match &answer {
        Value::Object(o) => o.iter().map(|(id, v)| parse(id, v)).collect(),
        Value::Null => vec![],
        _ => return Err(Error::failed("DSM's project list is not readable")),
    };
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

fn find(dsm: &dyn Dsm, name: &str) -> Result<Project> {
    let mut found = projects(dsm)?;
    found.retain(|p| p.name == name);
    match found.len() {
        0 => Err(Error::failed(format!("there is no project {}", safe(name)))),
        1 => Ok(found.remove(0)),
        n => Err(Error::failed(format!(
            "{n} projects are called {}",
            safe(name)
        ))),
    }
}

pub fn list_all(dsm: &dyn Dsm) -> Result<Outcome> {
    let all = projects(dsm)?;
    let mut rows = vec![
        ["NAME", "STATUS", "CONTAINERS", "FOLDER"]
            .map(String::from)
            .to_vec(),
    ];
    rows.extend(all.iter().map(|p| {
        vec![
            p.name.clone(),
            p.status.clone(),
            p.containers.to_string(),
            p.folder.clone(),
        ]
    }));
    Ok(Outcome::new(json!({ "projects": all }), table(&rows)))
}

fn content(dsm: &dyn Dsm, project: &Project) -> Result<String> {
    let answer = dsm.call(&read("Project", "get").arg("id", project.id.as_str()))?;
    match answer["content"].as_str() {
        Some(c) => Ok(c.to_string()),
        None => Err(Error::failed("DSM did not send the compose file")),
    }
}

fn get(dsm: &dyn Dsm, name: &str, show_secrets: bool) -> Result<Outcome> {
    let project = find(dsm, name)?;
    let mut compose = content(dsm, &project)?;
    if !show_secrets {
        compose = secrets::mask(&compose);
    }
    let shown = format!(
        "name    {}\nstatus  {}\nfolder  {}\n\n{}",
        safe(&project.name),
        safe(&project.status),
        safe(&project.folder),
        safe_lines(&compose)
    );
    let data = json!({"project": project, "compose": compose, "masked": !show_secrets});
    Ok(Outcome::new(data, shown))
}

/// What has to happen to the bind mounts before a build.
#[derive(Debug, Default, Serialize)]
struct Mounts {
    /// Missing folders inside the project folder.
    create: Vec<String>,
    /// Missing, but outside of the project folder or probably a file.
    missing: Vec<String>,
    /// Could not be looked up.
    unchecked: Vec<String>,
}

impl Mounts {
    fn check(dsm: &dyn Dsm, compose: &str, project: &Project) -> Result<Self> {
        let mut result = Mounts::default();
        for source in compose::sources(compose) {
            let (path, inside) =
                match compose::resolve(&source, &project.real_folder, &project.folder) {
                    None => continue,
                    Some(Mount::Unknown(s)) => {
                        result.unchecked.push(s);
                        continue;
                    }
                    Some(Mount::Inside(p)) => (p, true),
                    Some(Mount::Elsewhere(p)) => (p, false),
                };
            match files::stat_one(dsm, &path) {
                Ok(Some(_)) => {}
                Ok(None) if inside && !compose::looks_like_file(&path) => result.create.push(path),
                Ok(None) => result.missing.push(path),
                Err(Error::Dsm { .. }) => result.unchecked.push(path),
                Err(e) => return Err(e),
            }
        }
        Ok(result)
    }
    fn text(&self) -> String {
        let line = |what: &str, paths: &[String]| {
            if paths.is_empty() {
                return String::new();
            }
            let all: Vec<String> = paths.iter().map(|p| safe(p)).collect();
            format!("{what}: {}\n", all.join(", "))
        };
        line("folders to create", &self.create)
            + &line("missing on the NAS, create them yourself", &self.missing)
            + &line("mounts that could not be checked", &self.unchecked)
    }
}

fn create(ctx: &Ctx, name: &str, file: &Path, folder: &str) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let letter = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !name.starts_with(letter) || !name.chars().all(|c| letter(c) || "-_".contains(c)) {
        return Err(Error::Usage(
            "a project name has only lowercase letters, digits, - and _".into(),
        ));
    }
    let compose = std::fs::read_to_string(file)
        .map_err(|e| Error::Usage(format!("cannot read {}: {e}", file.display())))?;
    let folder = files::clean_path(folder)?;
    if projects(dsm)?.iter().any(|p| p.name == name) {
        return Err(Error::failed(format!("there is already a project {name}")));
    }
    match files::stat_one(dsm, &folder)? {
        Some(e) if !e.folder => {
            return Err(Error::failed(format!("{} is not a folder", safe(&folder))));
        }
        Some(_) => {
            for file in COMPOSE_NAMES {
                let path = format!("{folder}/{file}");
                if files::stat_one(dsm, &path)?.is_some() {
                    ctx.confirm(&format!(
                        "{} exists and may be replaced. Create project {name} in this folder?",
                        safe(&path)
                    ))?;
                }
            }
        }
        None => files::make_folder(dsm, &folder, false)?,
    }
    let call = Call::write("SYNO.Docker.Project", "create")
        .version(1)
        .arg("name", name)
        .arg("content", compose)
        .arg("share_path", folder)
        .arg("enable_service_portal", false)
        .arg("service_portal_name", "")
        .arg("service_portal_port", 0)
        .arg("service_portal_protocol", "");
    dsm.call(&call)?;
    let project = find(dsm, name)?;
    let shown = format!("project {name} was created; `docker project build {name}` starts it\n");
    Ok(Outcome::new(json!({ "project": project }), shown))
}

fn build(ctx: &Ctx, name: &str) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let project = find(dsm, name)?;
    let mounts = Mounts::check(dsm, &content(dsm, &project)?, &project)?;
    ctx.confirm(&format!(
        "{}Build project {}? Its containers are created again and lose what they keep outside of \
         volumes.",
        mounts.text(),
        safe(name)
    ))?;
    for folder in &mounts.create {
        files::make_folder(dsm, folder, true)?;
    }
    let mut outcome = stream(dsm, &project, "build_stream").map_err(|e| match e {
        Error::Failed(m) if !mounts.missing.is_empty() => Error::failed(format!(
            "{m}; missing on the NAS: {}",
            safe(&mounts.missing.join(", "))
        )),
        e => e,
    })?;
    outcome.data["mounts"] = json!(mounts);
    Ok(outcome)
}

/// Shows DSM's text stream as progress and keeps its last line.
#[derive(Default)]
struct Progress {
    line: Vec<u8>,
    last: String,
}

/// A longer line is shown in pieces.
const LINE_LIMIT: usize = 16 * 1024;

impl Progress {
    fn end_line(&mut self) {
        let line = String::from_utf8_lossy(&std::mem::take(&mut self.line))
            .trim()
            .to_string();
        if !line.is_empty() {
            eprintln!("{}", safe(&line));
            self.last = line;
        }
    }
    fn exit_code(mut self) -> (Option<i64>, String) {
        self.end_line();
        let code = self.last.strip_prefix("Exit Code:");
        (code.and_then(|c| c.trim().parse().ok()), self.last)
    }
}

impl Write for Progress {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        for byte in data {
            if *byte == b'\n' || self.line.len() >= LINE_LIMIT {
                self.end_line();
            }
            if *byte != b'\n' {
                self.line.push(*byte);
            }
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn stream(dsm: &dyn Dsm, project: &Project, method: &str) -> Result<Outcome> {
    let call = Call::write("SYNO.Docker.Project", method)
        .version(1)
        .arg("id", project.id.as_str())
        .timeout(3600);
    let what = method.trim_end_matches("_stream");
    let name = safe(&project.name);
    let mut progress = Progress::default();
    dsm.download(&call, &mut progress)?;
    match progress.exit_code() {
        (Some(0), _) => {}
        (Some(n), _) => {
            return Err(Error::failed(format!(
                "{what} of project {name} failed with exit code {n}"
            )));
        }
        (None, last) => {
            return Err(Error::failed(format!(
                "{what} of project {name} did not report an exit code; last line: {}",
                safe(&last)
            )));
        }
    }
    let now = find(dsm, &project.name)?;
    let running = now.status.eq_ignore_ascii_case("running");
    if running != (what != "stop") {
        return Err(Error::failed(format!(
            "DSM reported success, but project {name} is {}",
            safe(&now.status)
        )));
    }
    let shown = format!("project {name} is {}\n", safe(&now.status));
    Ok(Outcome::new(json!({ "project": now }), shown))
}

fn delete(ctx: &Ctx, name: &str) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let project = find(dsm, name)?;
    if project.status.eq_ignore_ascii_case("running") {
        return Err(Error::failed(format!(
            "project {} is running: stop it first",
            safe(name)
        )));
    }
    ctx.confirm(&format!(
        "Delete project {} and its {} containers? The folder {} stays.",
        safe(name),
        project.containers,
        safe(&project.folder)
    ))?;
    let call = Call::write("SYNO.Docker.Project", "delete")
        .version(1)
        .arg("id", project.id.as_str());
    dsm.call(&call)?;
    if projects(dsm)?.iter().any(|p| p.id == project.id) {
        return Err(Error::failed(format!(
            "DSM reported success, but project {} still exists",
            safe(name)
        )));
    }
    let shown = format!("deleted project {}\n", safe(name));
    Ok(Outcome::new(json!({ "deleted": project }), shown))
}
