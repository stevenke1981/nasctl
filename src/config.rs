//! `config.toml`. Every key is optional and unknown keys are errors.
use crate::error::{Error, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The file this came from, or where it would be.
    #[serde(skip)]
    pub file: PathBuf,
    pub nas: Nas,
    pub auth: Auth,
    pub tls: Tls,
    pub session: Session,
    pub snapshots: Snapshots,
    pub alert: Alert,
    pub deploy: Deploy,
    pub incident: Incident,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Nas {
    /// Label in alerts.
    pub name: String,
    /// DSM addresses, tried in order.
    pub origins: Vec<String>,
    pub lan_ip: String,
    /// Only needed when the NAS does not hold its public address itself.
    pub public_ip: String,
    /// CIDR networks sign-ins are expected from. Empty: every private address.
    pub allowed_networks: Vec<String>,
    pub connect_timeout_secs: u64,
    /// Newest DSM build expected, e.g. `7.4.1-90080-1`. Empty: not checked.
    pub latest_dsm: String,
}

impl Default for Nas {
    fn default() -> Self {
        Nas {
            name: "nas".into(),
            origins: vec![],
            lan_ip: String::new(),
            public_ip: String::new(),
            allowed_networks: vec![],
            connect_timeout_secs: 3,
            latest_dsm: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The first one that is set up: command, keyring, environment, prompt.
    #[default]
    Auto,
    Command,
    Keyring,
    Env,
    Prompt,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Auth {
    pub username: String,
    pub source: Source,
    /// Program and arguments that print the password; no shell is involved.
    pub password_command: Vec<String>,
    /// Program and arguments that print the current 2-step code.
    pub otp_command: Vec<String>,
    /// Service name of the entry in the system's credential store.
    pub keyring_service: String,
}

impl Default for Auth {
    fn default() -> Self {
        Auth {
            username: String::new(),
            source: Source::Auto,
            password_command: vec![],
            otp_command: vec![],
            keyring_service: "nasctl".into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    /// `true`: check against the system's CAs. `false`: trust the first certificate and pin it.
    pub verify: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Session {
    /// Device name DSM shows for a trusted device.
    pub device_name: String,
    pub trust_device: bool,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            device_name: "nasctl".into(),
            trust_device: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Snapshots {
    /// Shared folders to watch. Empty: the audit checks all of them.
    pub shares: Vec<String>,
    pub max_age_hours: u32,
    /// Used for schedules the audit creates.
    pub retain_days: u32,
    pub hour: u8,
    pub minute: u8,
}

impl Default for Snapshots {
    fn default() -> Self {
        Snapshots {
            shares: vec![],
            max_age_hours: 26,
            retain_days: 14,
            hour: 3,
            minute: 30,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Alert {
    /// JSON file with `url` and `header`.
    pub webhook_file: String,
    /// Report packages installed on another volume, e.g. `/volume1`.
    pub package_volume: String,
    pub folders: Vec<WatchedFolder>,
}

/// A folder that must keep receiving files, e.g. camera recordings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchedFolder {
    pub path: String,
    pub max_age_minutes: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Deploy {
    /// File Station folder for temporary uploads, e.g. `/docker/.nasctl`.
    pub stage_dir: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Incident {
    pub autoblock_attempts: u32,
    pub autoblock_within_minutes: u32,
    /// Also allow 127.0.0.1: a userspace VPN on the NAS delivers its clients as 127.0.0.1.
    pub autoblock_allow_loopback: bool,
    /// Additional known-bad addresses and strings.
    pub ioc_ips: Vec<String>,
    pub ioc_strings: Vec<String>,
    /// Accounts the deep scan treats as known.
    pub allowed_users: Vec<String>,
}

impl Default for Incident {
    fn default() -> Self {
        Incident {
            autoblock_attempts: 10,
            autoblock_within_minutes: 5,
            autoblock_allow_loopback: false,
            ioc_ips: vec![],
            ioc_strings: vec![],
            allowed_users: vec![],
        }
    }
}

impl Nas {
    /// Whether a sign-in from `ip` is expected: it is in `allowed_networks` or, when that is
    /// empty, in an address range that is not reachable from the internet.
    pub fn expects(&self, ip: IpAddr) -> Result<bool> {
        let ip = ip.to_canonical();
        if self.allowed_networks.is_empty() {
            return Ok(match ip {
                IpAddr::V4(a) => {
                    let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
                    a.is_private() || a.is_loopback() || a.is_link_local() || shared
                }
                IpAddr::V6(a) => {
                    a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local()
                }
            });
        }
        for entry in &self.allowed_networks {
            let net = parse_network(entry)?;
            if net.contains(&ip) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// `192.0.2.0/24` or a single address.
pub fn parse_network(text: &str) -> Result<IpNet> {
    let t = text.trim();
    t.parse::<IpNet>()
        .or_else(|_| t.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| Error::Usage(format!("{text:?} is not a network such as 192.0.2.0/24")))
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| invalid(text, &e))
    }
    /// Reads `path`, `$NASCTL_CONFIG` or the default file. Only the default one may be missing.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        Self::read(path, false)
    }
    /// For the commands that create the file: it may be missing wherever it is.
    pub fn load_or_new(path: Option<&Path>) -> Result<Self> {
        Self::read(path, true)
    }
    fn read(path: Option<&Path>, may_be_missing: bool) -> Result<Self> {
        let explicit = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("NASCTL_CONFIG").map(PathBuf::from));
        let may_be_missing = may_be_missing || explicit.is_none();
        let file = match explicit {
            Some(p) => p,
            None => default_file()?,
        };
        let mut config = match std::fs::read_to_string(&file) {
            Ok(text) => Self::parse(&text).map_err(|e| match e {
                Error::Usage(why) => Error::Usage(format!("{}: {why}", file.display())),
                e => e,
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && may_be_missing => Self::default(),
            Err(e) => {
                return Err(Error::Usage(format!("cannot read {}: {e}", file.display())));
            }
        };
        config.file = file;
        Ok(config)
    }
}

/// Names the line, but shows neither it nor a value: somebody may have written a password there.
fn invalid(text: &str, e: &toml::de::Error) -> Error {
    let line = e
        .span()
        .and_then(|s| text.get(..s.start))
        .map(|before| format!("line {}: ", before.matches('\n').count() + 1))
        .unwrap_or_default();
    let message = e.message();
    let shown = match (message.find('"'), message.rfind('"')) {
        (Some(a), Some(b)) if a < b => format!("{}...{}", &message[..=a], &message[b..]),
        _ => match message.strip_prefix("unknown variant `") {
            Some(rest) => {
                let expected = rest.split_once('`').map_or("", |(_, e)| e);
                format!("unknown value{expected}")
            }
            None => message.to_string(),
        },
    };
    Error::Usage(format!("invalid configuration: {line}{shown}"))
}

fn dirs() -> Result<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", "nasctl")
        .ok_or_else(|| Error::failed("this account has no home folder"))
}

pub fn default_file() -> Result<PathBuf> {
    Ok(dirs()?.config_dir().join("config.toml"))
}

/// Folder for certificate pins, the cached session, the device token and alert baselines.
/// `$NASCTL_STATE_DIR` overrides it.
pub fn state_dir() -> Result<PathBuf> {
    match std::env::var_os("NASCTL_STATE_DIR") {
        Some(d) => Ok(d.into()),
        None => Ok(dirs()?.data_local_dir().to_path_buf()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_survive_a_round_trip() {
        let c = Config::default();
        assert_eq!(Config::parse(&toml::to_string(&c).unwrap()).unwrap(), c);
        assert_eq!(Config::parse("").unwrap(), c);
    }

    #[test]
    fn expected_networks() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut nas = Nas::default();
        for a in [
            "10.1.2.3",
            "100.100.1.1",
            "127.0.0.1",
            "::ffff:192.168.1.2",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(nas.expects(ip(a)).unwrap(), "{a}");
        }
        for a in [
            "100.128.0.1",
            "203.0.113.9",
            "::ffff:203.0.113.9",
            "2001:db8::1",
        ] {
            assert!(!nas.expects(ip(a)).unwrap(), "{a}");
        }
        nas.allowed_networks = vec!["192.0.2.0/24".into(), "2001:db8::1".into()];
        assert!(nas.expects(ip("192.0.2.200")).unwrap());
        assert!(nas.expects(ip("2001:db8::1")).unwrap());
        assert!(!nas.expects(ip("10.1.2.3")).unwrap());
        nas.allowed_networks = vec!["home".into()];
        assert!(nas.expects(ip("10.1.2.3")).is_err());
    }

    #[test]
    fn a_typo_is_an_error() {
        let e = Config::parse("[nas]\norigin = 'https://192.0.2.1:5001'").unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(e.to_string().contains("origin"), "{e}");
    }

    #[test]
    fn a_misplaced_password_is_not_shown() {
        for bad in [
            "[auth]\npassword = 'hunter2'",
            "[auth]\npassword_command = 'hunter2'",
            "[auth]\nsource = 'hunter2'",
            "[auth]\nusername = hunter2",
        ] {
            let e = Config::parse(bad).unwrap_err().to_string();
            assert!(!e.contains("hunter2"), "{e}");
            assert!(e.contains("line 2"), "{e}");
        }
    }

    #[test]
    fn only_setup_may_name_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("new.toml");
        assert_eq!(Config::load(Some(&file)).unwrap_err().exit_code(), 2);
        assert_eq!(Config::load_or_new(Some(&file)).unwrap().file, file);
        std::fs::write(&file, "[nas]\nname = 1").unwrap();
        let e = Config::load_or_new(Some(&file)).unwrap_err().to_string();
        assert!(e.contains("new.toml") && e.contains("line 2"), "{e}");
    }
}
