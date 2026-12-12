//! The baseline between runs: one JSON file per NAS in `state_dir()`, written atomically, and
//! a lock file so that two runs (a timer that fires while the last run is still going) cannot
//! overwrite each other.
use super::finding::{Finding, Level};
use crate::config::Config;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;
/// A lock older than this is the leftover of a run that was killed.
const STALE_LOCK_SECS: u64 = 1800;
/// Events kept for a webhook that stays unreachable; the oldest are dropped.
pub const MAX_PENDING: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskState {
    pub name: String,
    pub power_cycles: Option<u64>,
}

/// A condition the webhook knows about.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tracked {
    pub code: String,
    pub subject: String,
    pub group: String,
    pub level: Level,
    pub message: String,
    pub first_seen: i64,
    /// When the webhook was last told. `None`: not delivered yet.
    pub notified_at: Option<i64>,
}

/// An event that waits for a webhook that did not answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEvent {
    pub finding: Finding,
    pub detected_at: i64,
}

/// The last sign-in that DSM refused, to say the same thing while no new attempt is made.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastFailure {
    pub code: String,
    /// 4: rejected, 5: blocked by auto block.
    pub exit: u8,
    pub message: String,
}

/// Seconds to wait after the `failures`-th refused sign-in: 10 minutes, doubled each time, at
/// most 6 hours. Every attempt with a wrong password counts against DSM's auto block.
pub fn signin_pause(failures: u32) -> i64 {
    (600_i64 << failures.saturating_sub(1).min(10)).min(6 * 3600)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub version: u32,
    pub last_run: Option<i64>,
    /// NAS clock at the last run that read the whole sign-in log.
    pub nas_time: Option<String>,
    pub boot: Option<i64>,
    pub disks: BTreeMap<String, DiskState>,
    /// `time|user|address` of external sign-ins that were reported.
    pub reported_signins: Vec<String>,
    pub conditions: BTreeMap<String, Tracked>,
    pub pending_events: Vec<PendingEvent>,
    pub dropped_events: u64,
    pub last_heartbeat: Option<i64>,
    /// Refused sign-ins in a row, and when the next unattended run may try again.
    pub signin_failures: u32,
    pub signin_retry_at: Option<i64>,
    pub signin_last: Option<LastFailure>,
}

impl Default for State {
    fn default() -> Self {
        State {
            version: VERSION,
            last_run: None,
            nas_time: None,
            boot: None,
            disks: BTreeMap::new(),
            reported_signins: Vec::new(),
            conditions: BTreeMap::new(),
            pending_events: Vec::new(),
            dropped_events: 0,
            last_heartbeat: None,
            signin_failures: 0,
            signin_retry_at: None,
            signin_last: None,
        }
    }
}

pub struct Loaded {
    pub state: State,
    /// No usable baseline existed, so events cannot be told apart from the status quo.
    pub first_run: bool,
    /// Set when a file was found but could not be used: what was done with it.
    pub corrupt: Option<String>,
}

pub struct Paths {
    pub state: PathBuf,
    pub lock: PathBuf,
}

impl Paths {
    /// One file per NAS: its label and the addresses it is reached at.
    pub fn new(dir: &Path, config: &Config) -> Self {
        let label: String = config
            .nas
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(40)
            .collect();
        let digest = Sha256::digest(config.nas.origins.join("\n").as_bytes());
        let id: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        let stem = format!("alert-{label}-{id}");
        Paths {
            state: dir.join(format!("{stem}.json")),
            lock: dir.join(format!("{stem}.lock")),
        }
    }
}

impl State {
    /// `set_aside`: a file that cannot be used is renamed. Not with `--no-update`, which must
    /// leave everything as it is.
    pub fn load(path: &Path, now: i64, set_aside: bool) -> Result<Loaded> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Loaded {
                    state: State::default(),
                    first_run: true,
                    corrupt: None,
                });
            }
            Err(e) => {
                return Err(Error::failed(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        match serde_json::from_slice::<State>(&bytes) {
            Ok(state) if state.version == VERSION => Ok(Loaded {
                state,
                first_run: false,
                corrupt: None,
            }),
            parsed => {
                let why = match parsed {
                    Ok(s) => format!("it has version {}, this nasctl writes {VERSION}", s.version),
                    Err(e) => e.to_string(),
                };
                let aside = PathBuf::from(format!("{}.corrupt-{now}", path.display()));
                let moved = if !set_aside {
                    "it was left in place (--no-update)".to_string()
                } else {
                    match std::fs::rename(path, &aside) {
                        Ok(()) => format!("it was set aside as {}", aside.display()),
                        Err(e) => {
                            format!("it could not be set aside ({e}) and will be overwritten")
                        }
                    }
                };
                Ok(Loaded {
                    state: State::default(),
                    first_run: true,
                    corrupt: Some(format!(
                        "the alert state file was unusable ({why}): {moved}"
                    )),
                })
            }
        }
    }

    /// Writes next to the target and renames over it, so that a crash leaves the old file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        let write = || -> std::io::Result<()> {
            let mut f = private_file(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            Error::failed(format!("cannot write {}: {e}", path.display()))
        })
    }
}

#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    // The per-user profile folder is the protection on Windows.
    std::fs::File::create(path)
}

/// Removes the lock file when dropped.
#[derive(Debug)]
pub struct Lock(PathBuf);

impl Lock {
    pub fn acquire(path: &Path) -> Result<Lock> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        for _ in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Lock(path.to_path_buf()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let age = std::fs::metadata(path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map_or(0, |d| d.as_secs());
                    if age < STALE_LOCK_SECS {
                        return Err(Error::failed(format!(
                            "another nasctl alert run is in progress (lock {}); \
                             if none is, delete the file",
                            path.display()
                        )));
                    }
                    eprintln!("nasctl: removing a stale alert lock ({age} s old)");
                    std::fs::remove_file(path)?;
                }
                Err(e) => {
                    return Err(Error::failed(format!(
                        "cannot lock {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        Err(Error::failed(format!("cannot lock {}", path.display())))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_survives_a_round_trip_and_a_corrupt_one_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.json");
        let first = State::load(&path, 5, true).unwrap();
        assert!(first.first_run && first.corrupt.is_none());
        let mut s = State {
            last_run: Some(7),
            ..State::default()
        };
        s.disks.insert(
            "sata1".into(),
            DiskState {
                name: "Drive 1".into(),
                power_cycles: Some(3),
            },
        );
        s.save(&path).unwrap();
        assert!(!dir.path().join("s.json.tmp").exists());
        let back = State::load(&path, 5, true).unwrap();
        assert!(!back.first_run);
        assert_eq!(back.state, s);

        std::fs::write(&path, b"{ not json").unwrap();
        let bad = State::load(&path, 99, true).unwrap();
        assert!(bad.first_run);
        assert!(bad.corrupt.unwrap().contains("set aside"));
        assert!(dir.path().join("s.json.corrupt-99").exists());
        assert!(!path.exists());

        std::fs::write(&path, br#"{"version": 99}"#).unwrap();
        assert!(State::load(&path, 100, true).unwrap().corrupt.is_some());
    }

    #[test]
    fn one_run_at_a_time_and_a_stale_lock_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.lock");
        let lock = Lock::acquire(&path).unwrap();
        let busy = Lock::acquire(&path).unwrap_err();
        assert!(busy.to_string().contains("in progress"), "{busy}");
        drop(lock);
        assert!(!path.exists());

        let _old = Lock::acquire(&path).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        file.set_modified(long_ago).unwrap();
        let again = Lock::acquire(&path);
        assert!(again.is_ok());
    }

    #[test]
    fn files_are_per_nas() {
        let mut a = Config::default();
        let mut b = Config::default();
        a.nas.origins = vec!["https://192.0.2.1:5001".into()];
        b.nas.origins = vec!["https://192.0.2.2:5001".into()];
        let dir = Path::new("x");
        assert_ne!(Paths::new(dir, &a).state, Paths::new(dir, &b).state);
        a.nas.name = "../evil name".into();
        let p = Paths::new(dir, &a).state;
        assert_eq!(p.parent(), Some(dir));
    }
}
