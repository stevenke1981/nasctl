//! Files below `state_dir()`: certificate pins, the kept session and device tokens.
use crate::error::{Error, Result};
use crate::secret::Secret;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

const PINS: &str = "certificates.json";
const SESSION: &str = "session.json";
const DEVICES: &str = "devices.json";

#[derive(Debug, Clone)]
pub struct StateDir(PathBuf);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pin {
    pub sha256: String,
    pub first_seen: String,
}

/// The session `nasctl login` leaves behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSession {
    pub origin: String,
    pub account: String,
    pub sid: Secret,
    pub token: Secret,
}

impl StateDir {
    pub fn new(folder: impl Into<PathBuf>) -> Self {
        StateDir(folder.into())
    }

    /// Keeps two processes from losing each other's entries.
    fn lock(&self) -> Result<fs::File> {
        create_private_dir(&self.0)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.0.join(".lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// An unreadable pin file is an error: treating it as empty would trust any certificate.
    pub fn pins(&self) -> Result<BTreeMap<String, Pin>> {
        let path = self.0.join(PINS);
        let broken = |why: String| {
            Error::failed(format!(
                "cannot read the trusted certificates in {}: {why}",
                path.display()
            ))
        };
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| broken(e.to_string())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(broken(e.to_string())),
        }
    }
    /// Stores the pin unless the address has one by now; returns the one that counts.
    pub fn add_pin(&self, origin: &str, sha256: String) -> Result<String> {
        let _lock = self.lock()?;
        let mut pins = self.pins()?;
        let pin = pins.entry(origin.to_string()).or_insert_with(|| Pin {
            sha256,
            first_seen: jiff::Timestamp::now().strftime("%FT%TZ").to_string(),
        });
        let counts = pin.sha256.clone();
        self.write(PINS, &json!(pins))?;
        Ok(counts)
    }
    /// Whether there was one.
    pub fn remove_pin(&self, origin: &str) -> Result<bool> {
        let _lock = self.lock()?;
        let mut pins = self.pins()?;
        let removed = pins.remove(origin).is_some();
        if removed {
            self.write(PINS, &json!(pins))?;
        }
        Ok(removed)
    }

    /// `None` also when the file is damaged; then a new sign-in replaces it.
    pub fn session(&self) -> Option<KeptSession> {
        let text = fs::read_to_string(self.0.join(SESSION)).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        let field = |key: &str| v[key].as_str().map(str::to_string);
        Some(KeptSession {
            origin: field("origin")?,
            account: field("account")?,
            sid: Secret::new(field("sid").filter(|s| !s.is_empty())?),
            token: Secret::new(field("syno_token")?),
        })
    }
    pub fn save_session(&self, s: &KeptSession) -> Result<()> {
        self.write(
            SESSION,
            &json!({
                "origin": s.origin,
                "account": s.account,
                "sid": s.sid.expose(),
                "syno_token": s.token.expose(),
            }),
        )
    }
    pub fn remove_session(&self) -> Result<bool> {
        remove(&self.0.join(SESSION))
    }

    /// Device tokens are kept per account and address, so that one NAS never gets another's.
    pub fn device(&self, origin: &str, account: &str) -> Option<Secret> {
        let id = self
            .devices()
            .get(&device_key(origin, account))?
            .as_str()?
            .to_string();
        Some(Secret::new(id))
    }
    pub fn save_device(&self, origin: &str, account: &str, id: &Secret) -> Result<()> {
        let _lock = self.lock()?;
        let mut all = self.devices();
        all.insert(device_key(origin, account), json!(id.expose()));
        self.write(DEVICES, &Value::Object(all))
    }
    pub fn remove_devices(&self) -> Result<bool> {
        remove(&self.0.join(DEVICES))
    }
    fn devices(&self) -> Map<String, Value> {
        fs::read_to_string(self.0.join(DEVICES))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn write(&self, name: &str, value: &Value) -> Result<()> {
        create_private_dir(&self.0)?;
        write_private(&self.0.join(name), format!("{value:#}\n").as_bytes())
    }
}

fn device_key(origin: &str, account: &str) -> String {
    format!("{account} {origin}")
}

fn remove(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::failed(format!(
            "cannot delete {}: {e}",
            path.display()
        ))),
    }
}

/// Mode 700 on Unix. On Windows the user's profile folder is already private.
pub fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(|e| Error::failed(format!("cannot create {}: {e}", path.display())))
}

/// Replaces `path` in one step; the new file is readable only by the user from the start.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    // Keep a symbolic link (dotfiles) and replace the file it points to.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let failed = |e: std::io::Error| Error::failed(format!("cannot write {}: {e}", path.display()));
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| Error::failed(format!("no random numbers: {e}")))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let unique = u64::from_ne_bytes(random);
    let temporary = path.with_file_name(format!(".{name}.{unique:016x}"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&temporary)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&temporary, &path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAS: &str = "https://192.0.2.10:5001";

    #[test]
    fn pins_are_kept_until_removed() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path().join("new"));
        assert!(state.pins().unwrap().is_empty());
        assert_eq!(state.add_pin(NAS, "AA".into()).unwrap(), "AA");
        assert_eq!(
            state.add_pin(NAS, "BB".into()).unwrap(),
            "AA",
            "never replaced"
        );
        assert!(!state.remove_pin("https://192.0.2.11:5001").unwrap());
        assert!(state.remove_pin(NAS).unwrap());
        assert!(state.pins().unwrap().is_empty());
    }

    #[test]
    fn a_damaged_pin_file_does_not_mean_no_pins() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(PINS), "{").unwrap();
        let state = StateDir::new(dir.path());
        assert!(state.pins().is_err());
        assert!(state.add_pin(NAS, "AA".into()).is_err());
    }

    #[test]
    fn sessions_and_devices_survive_and_leave_no_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::new(dir.path());
        let kept = KeptSession {
            origin: NAS.into(),
            account: "ops".into(),
            sid: Secret::new("s1"),
            token: Secret::new("t1"),
        };
        state.save_session(&kept).unwrap();
        state.save_session(&kept).unwrap();
        assert_eq!(state.session(), Some(kept));
        state.save_device(NAS, "ops", &Secret::new("d1")).unwrap();
        assert_eq!(state.device(NAS, "ops"), Some(Secret::new("d1")));
        assert_eq!(state.device(NAS, "other"), None);
        assert_eq!(state.device("https://192.0.2.11:5001", "ops"), None);
        assert!(state.remove_session().unwrap());
        assert!(!state.remove_session().unwrap());
        assert_eq!(state.session(), None);
        let left: Vec<_> = fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(left.len(), 2, "{left:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(DEVICES))
                .unwrap()
                .permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
    }
}
