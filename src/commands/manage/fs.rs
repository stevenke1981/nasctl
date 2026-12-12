use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::files::{self, Entry};
use crate::outcome::{Outcome, safe, table};
use serde_json::json;
use std::fs::File;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// Paths are File Station paths: `/share/folder/file`, without `/volume1`.
#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// List a folder, or the shared folders
    Ls { path: Option<String> },
    /// Create a folder and the folders above it
    Mkdir { path: String },
    /// Download one file
    Get {
        path: String,
        /// File or existing folder on this computer; default: the same name in the current folder
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Replace an existing file on this computer
        #[arg(long)]
        force: bool,
    },
    /// Upload one file into a folder that exists
    Put {
        file: PathBuf,
        folder: String,
        /// Replace a file of the same name on the NAS
        #[arg(long)]
        overwrite: bool,
    },
    /// Delete files, and folders with everything in them
    Rm {
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<String>,
    },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Ls { path } => ls(ctx, path.as_deref()),
        Command::Mkdir { path } => {
            let path = files::clean_path(path)?;
            files::make_folder(ctx.dsm.as_ref(), &path, true)?;
            let text = format!("{} exists\n", safe(&path));
            Ok(Outcome::new(json!({"path": path}), text))
        }
        Command::Get {
            path,
            output,
            force,
        } => get(ctx, path, output.as_deref(), *force),
        Command::Put {
            file,
            folder,
            overwrite,
        } => put(ctx, file, folder, *overwrite),
        Command::Rm { paths } => rm(ctx, paths),
    }
}

fn size_text(entry: &Entry) -> String {
    match entry.size {
        _ if entry.folder => "folder".into(),
        Some(n) => n.to_string(),
        None => "?".into(),
    }
}

fn time_text(entry: &Entry) -> String {
    let seconds = entry.modified.and_then(|t| i64::try_from(t).ok());
    seconds
        .and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| {
            let local = t.to_zoned_datetime(jiff::tz::TimeZone::system());
            local.strftime("%Y-%m-%d %H:%M").to_string()
        })
        .unwrap_or_default()
}

fn ls(ctx: &Ctx, path: Option<&str>) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let entries = match path.filter(|p| *p != "/") {
        None => files::shares(dsm)?,
        Some(p) => files::list_folder(dsm, &files::clean_path(p)?)?,
    };
    let mut rows = vec![vec!["SIZE".into(), "MODIFIED".into(), "NAME".into()]];
    rows.extend(
        entries
            .iter()
            .map(|e| vec![size_text(e), time_text(e), e.name.clone()]),
    );
    Ok(Outcome::new(json!({"entries": entries}), table(&rows)))
}

/// Whether a name can be used as a file name on this computer without meaning something else.
fn is_plain_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|d| stem.eq_ignore_ascii_case(d))
        || (stem.len() == 4
            && stem.is_char_boundary(3)
            && ["COM", "LPT"]
                .iter()
                .any(|d| stem[..3].eq_ignore_ascii_case(d)));
    !name.is_empty()
        && !device
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || r#"/\:*?"<>|"#.contains(c))
}

fn target(path: &str, output: Option<&Path>) -> Result<PathBuf> {
    let folder = match output {
        Some(o) if !o.is_dir() => return Ok(o.to_path_buf()),
        Some(o) => o.to_path_buf(),
        None => PathBuf::new(),
    };
    let name = path.rsplit('/').next().unwrap_or_default();
    if !is_plain_name(name) {
        return Err(Error::Usage(format!(
            "{:?} cannot be a file name on this computer: name one with --output",
            safe(name)
        )));
    }
    Ok(folder.join(name))
}

/// A file that is deleted unless it gets its final name.
struct Partial {
    path: PathBuf,
    kept: bool,
}

impl Partial {
    /// Beside the target, so that the final rename stays on one file system.
    fn create(target: &Path) -> Result<(Self, File)> {
        let name = format!(".nasctl-{}.part", crate::root::random_hex(8)?);
        let path = target.with_file_name(name);
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).map_err(|e| {
            let folder = target.parent().unwrap_or(target);
            Error::failed(format!("cannot write to {:?}: {e}", folder.display()))
        })?;
        Ok((Partial { path, kept: false }, file))
    }
    fn finish(mut self, target: &Path, replace: bool) -> Result<()> {
        let exists = || Error::Usage(format!("{} exists: add --force", target.display()));
        if replace {
            std::fs::rename(&self.path, target)?;
            self.kept = true;
            return Ok(());
        }
        // A hard link fails when the target exists, even if it appeared a moment ago.
        match std::fs::hard_link(&self.path, target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(exists()),
            // File systems without hard links (FAT, some network folders).
            Err(_) if target.symlink_metadata().is_ok() => Err(exists()),
            Err(_) => {
                std::fs::rename(&self.path, target)?;
                self.kept = true;
                Ok(())
            }
        }
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn get(ctx: &Ctx, path: &str, output: Option<&Path>, force: bool) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let path = files::clean_path(path)?;
    let target = target(&path, output)?;
    if !force && target.symlink_metadata().is_ok() {
        return Err(Error::Usage(format!(
            "{} exists: add --force",
            target.display()
        )));
    }
    let entry = files::stat_one(dsm, &path)?.ok_or_else(|| missing(&path))?;
    if entry.folder {
        return Err(Error::Usage(format!("{} is a folder", safe(&path))));
    }
    let (partial, mut file) = Partial::create(&target)?;
    let size = files::download(dsm, &path, &mut file)?;
    file.sync_all()?;
    let written = file.metadata()?.len();
    drop(file);
    if written != size || entry.size.is_some_and(|s| s != written) {
        return Err(Error::failed(format!(
            "got {written} bytes of {}, expected {}; nothing was kept",
            safe(&path),
            entry.size.unwrap_or(size)
        )));
    }
    partial.finish(&target, force)?;
    let shown = target.display().to_string();
    let text = format!("{} ({written} bytes)\n", safe(&shown));
    let data = json!({"path": path, "file": shown, "size": written});
    Ok(Outcome::new(data, text))
}

fn missing(path: &str) -> Error {
    Error::failed(format!("{} does not exist", safe(path)))
}

fn put(ctx: &Ctx, file: &Path, folder: &str, overwrite: bool) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let folder = files::clean_path(folder)?;
    let cannot = |e: std::io::Error| Error::Usage(format!("cannot read {}: {e}", file.display()));
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Usage(format!("{} has no usable name", file.display())))?;
    let body = File::open(file).map_err(cannot)?;
    let meta = body.metadata().map_err(cannot)?;
    if !meta.is_file() {
        return Err(Error::Usage(format!("{} is not a file", file.display())));
    }
    let path = format!("{folder}/{name}");
    let found = files::stat(dsm, &[&folder, &path])?;
    if !found[0].as_ref().is_some_and(|e| e.folder) {
        return Err(Error::failed(format!(
            "{} is not a folder on the NAS",
            safe(&folder)
        )));
    }
    match &found[1] {
        Some(e) if e.folder => {
            return Err(Error::failed(format!("{} is a folder", safe(&path))));
        }
        Some(_) if !overwrite => {
            return Err(Error::failed(format!(
                "{} exists: add --overwrite to replace it",
                safe(&path)
            )));
        }
        Some(e) => ctx.confirm(&format!(
            "Replace {} ({} bytes, {}) on the NAS?",
            safe(&path),
            size_text(e),
            time_text(e)
        ))?,
        None => {}
    }
    // Only with a file to replace: one that appears meanwhile is not overwritten.
    let replace = found[1].is_some();
    files::upload(dsm, &folder, name, meta.len(), Box::new(body), replace)?;
    let text = format!("{} ({} bytes)\n", safe(&path), meta.len());
    Ok(Outcome::new(
        json!({"path": path, "size": meta.len()}),
        text,
    ))
}

fn rm(ctx: &Ctx, paths: &[String]) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    let mut wanted = vec![];
    for p in paths {
        let path = files::clean_path(p)?;
        if files::split_path(&path).is_none() {
            return Err(Error::Usage(format!(
                "{} is a shared folder; delete those in DSM's Control Panel",
                safe(&path)
            )));
        }
        if !wanted.contains(&path) {
            wanted.push(path);
        }
    }
    let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let found = files::stat(dsm, &wanted)?;
    let mut rows = vec![];
    for (path, entry) in wanted.iter().zip(&found) {
        let entry = entry.as_ref().ok_or_else(|| missing(path))?;
        let size = if entry.folder {
            let inside = files::list_folder(dsm, path)?.len();
            format!("folder with {inside} entries and all below")
        } else {
            format!("{} bytes", size_text(entry))
        };
        rows.push(vec![path.to_string(), size, time_text(entry)]);
    }
    ctx.confirm(&format!("{}Delete this from the NAS?", table(&rows)))?;
    files::delete(dsm, &wanted)?;
    let text = wanted
        .iter()
        .map(|p| format!("deleted {}\n", safe(p)))
        .collect::<String>();
    Ok(Outcome::new(json!({"deleted": wanted}), text))
}
