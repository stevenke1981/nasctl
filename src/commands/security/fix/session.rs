//! How this computer is connected to the NAS.
use crate::commands::security::address::{host_port, is_public};
use crate::commands::security::signins::{self, Log};
use crate::commands::security::state;
use crate::dsm::Dsm;
use crate::error::Result;
use std::net::{IpAddr, Ipv4Addr};

/// What the decisions about lock-outs are based on.
pub struct Session {
    host: String,
    pub account: String,
    pub log: Result<Log, String>,
    nas: Result<Vec<IpAddr>, String>,
}

impl Session {
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        let info = dsm.session()?;
        Ok(Session {
            host: host_port(&info.origin).map(|(h, _)| h).unwrap_or_default(),
            account: info.account,
            log: signins::load(dsm, 24).map_err(|e| e.to_string()),
            nas: state::own_addresses(dsm).map_err(|e| e.to_string()),
        })
    }
    /// The addresses a firewall has to keep open for this computer.
    pub fn own(&self) -> Result<Vec<Ipv4Addr>, String> {
        let log = self.log.as_ref().map_err(Clone::clone)?;
        // Without them, a session through a reverse proxy would look like a computer in the LAN.
        let nas = self.nas.as_ref().map_err(|e| {
            format!("the NAS's own addresses are not known, so the one in the log may be one ({e})")
        })?;
        signins::this_computer(&log.entries, &self.account, nas)
    }
    /// Why closing the ways in from the internet could cut this connection.
    pub fn remote(&self) -> Option<String> {
        if self.host.ends_with("quickconnect.to") {
            return Some("this connection itself goes through QuickConnect".into());
        }
        if self.host.parse().is_ok_and(|ip| !is_public(ip)) {
            return None;
        }
        match self.own() {
            Ok(_) => None,
            Err(e) => Some(format!(
                "this connection may depend on it ({e}); repeat this with the NAS's LAN address"
            )),
        }
    }
}
