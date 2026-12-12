//! What `incident contain` did, kept on this computer until `--release` has undone it.
use super::Signalled;
use crate::commands::security::process::Process;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frozen {
    pub pid: u32,
    pub start: u64,
    pub exe: String,
    /// The program path as the scripts encode it.
    pub exe_raw: String,
}

impl From<&Process> for Frozen {
    fn from(p: &Process) -> Self {
        Frozen {
            pid: p.pid,
            start: p.start,
            exe: p.exe.clone(),
            exe_raw: p.exe_raw.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// The address the NAS had.
    pub origin: String,
    /// Process ids mean nothing after a restart.
    pub boot: String,
    pub processes: Vec<Frozen>,
    /// Packages that were running before.
    pub packages: Vec<String>,
}

pub fn file(dir: &Path, nas: &str) -> PathBuf {
    let name: String = nas
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    dir.join(format!("contain-{name}.json"))
}

/// These values become words of a root script.
fn is_encoded(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'+' | b'-'))
}

impl Record {
    pub fn load(file: &Path) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::failed(format!("{}: {e}", file.display()))),
        };
        let damaged = || Error::failed(format!("{} is damaged", file.display()));
        let record: Record = serde_json::from_str(&text).map_err(|_| damaged())?;
        let ok = (record.processes.is_empty() || is_encoded(&record.boot))
            && record.processes.iter().all(|p| is_encoded(&p.exe_raw));
        if ok { Ok(Some(record)) } else { Err(damaged()) }
    }
    /// Removes the file when nothing is left to undo.
    pub fn save(&self, file: &Path) -> Result<()> {
        if self.is_empty() {
            return match std::fs::remove_file(file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let new = file.with_extension("new");
        std::fs::write(&new, format!("{:#}\n", serde_json::json!(self)))?;
        std::fs::rename(&new, file)?;
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.packages.is_empty()
    }
    /// A record of another NAS must not be mixed with this one.
    pub fn check_nas(&self, origin: &str, known: &[String]) -> Result<()> {
        let same = |a: &str, b: &str| {
            a.trim_end_matches('/')
                .eq_ignore_ascii_case(b.trim_end_matches('/'))
        };
        if self.is_empty()
            || same(&self.origin, origin)
            || known.iter().any(|o| same(o, &self.origin))
        {
            return Ok(());
        }
        Err(Error::failed(format!(
            "processes or packages of {} are still recorded as frozen; release them first",
            self.origin
        )))
    }
    pub fn add_processes(&mut self, frozen: &[Frozen], boot: &str) {
        if self.boot != boot {
            self.processes.clear();
            self.boot = boot.to_string();
        }
        for f in frozen {
            if !self.processes.contains(f) {
                self.processes.push(f.clone());
            }
        }
    }
    pub fn forget(&mut self, done: &[Signalled], results: &[&str]) {
        self.processes.retain(|p| {
            !done
                .iter()
                .any(|d| d.pid == p.pid && results.contains(&d.result.as_str()))
        });
    }
}
