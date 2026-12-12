//! What DSM says about the settings that the audit judges and `incident fix` changes.
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, number, text};
use serde_json::Value;
use std::net::IpAddr;

pub const PACKAGE_CONTROL: &str = "SYNO.Core.Package.Control";
pub const SMB: &str = "SYNO.Core.FileServ.SMB";
pub const QUICKCONNECT: &str = "SYNO.Core.QuickConnect";
pub const UPNP: &str = "SYNO.Core.QuickConnect.Upnp";
pub const ROUTER: &str = "SYNO.Core.PortForwarding.Rules";
pub const AUTOBLOCK: &str = "SYNO.Core.Security.AutoBlock";

pub(crate) use crate::model::snapshots::flag;

/// A switch that must be there: a missing one is unknown, never "off".
pub fn need_flag(v: &Value, key: &str, call: &Call) -> Result<bool> {
    flag(&v[key]).ok_or_else(|| Error::failed(format!("{} did not return {key}", call.label())))
}

fn read_flag(dsm: &dyn Dsm, call: Call, key: &str) -> Result<bool> {
    need_flag(&dsm.call(&call)?, key, &call)
}

/// The NAS's local time, as its logs write it.
pub fn nas_time(dsm: &dyn Dsm) -> Result<jiff::civil::DateTime> {
    let v = dsm.call(&Call::read("SYNO.Core.System", "info").version(1))?;
    let shown = text(&v, "time").replace('/', "-");
    jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", &shown)
        .map_err(|_| Error::failed(format!("cannot read the time of the NAS from {shown:?}")))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `None`: DSM reports a state that is neither running nor stopped.
    pub running: Option<bool>,
}

pub fn packages(dsm: &dyn Dsm) -> Result<Vec<Package>> {
    let v = dsm.call(
        &Call::read("SYNO.Core.Package", "list")
            .version(2)
            .arg("additional", vec!["status"]),
    )?;
    if !v["packages"].is_array() {
        return Err(Error::failed("DSM returned no list of packages"));
    }
    Ok(list(&v, "packages")
        .iter()
        .map(|p| {
            let status = match text(&p["additional"], "status") {
                s if s.is_empty() => text(p, "status"),
                s => s,
            };
            Package {
                id: text(p, "id"),
                name: text(p, "name"),
                version: text(p, "version"),
                running: match status.as_str() {
                    "running" => Some(true),
                    "stop" | "stopped" => Some(false),
                    _ => None,
                },
            }
        })
        .collect())
}

/// Waits until DSM reports the package as running or stopped; both take a while after DSM has
/// answered the request. A package that is gone counts as stopped.
pub fn wait_package(dsm: &dyn Dsm, id: &str, running: bool) -> Result<()> {
    for _ in 0..60 {
        let state = packages(dsm)?
            .into_iter()
            .find(|p| p.id == id)
            .map_or(Some(false), |p| p.running);
        if state == Some(running) {
            return Ok(());
        }
        if !cfg!(test) {
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
    let what = if running {
        "not running"
    } else {
        "still running"
    };
    Err(Error::failed(format!(
        "DSM accepted the request, but the package {id} is {what}"
    )))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Smb {
    pub on: bool,
    /// 0 = SMB1, 1 = SMB2, 2 = SMB2 with large MTU, 3 = SMB3.
    pub min: u64,
}

pub fn smb(dsm: &dyn Dsm) -> Result<Smb> {
    let v = dsm.call(&Call::read(SMB, "get"))?;
    Ok(Smb {
        // Unknown counts as on: that is the stricter judgement.
        on: flag(&v["enable_samba"]).unwrap_or(true),
        min: number(&v, "smb_min_protocol")
            .ok_or_else(|| Error::failed("DSM did not return the minimum SMB protocol"))?,
    })
}

pub fn quickconnect(dsm: &dyn Dsm) -> Result<bool> {
    read_flag(dsm, Call::read(QUICKCONNECT, "get"), "enabled")
}

pub fn upnp(dsm: &dyn Dsm) -> Result<bool> {
    read_flag(dsm, Call::read(UPNP, "get").version(1), "enabled")
}

/// DSM also answers with an error when no router is set up, but Synology documents no code for
/// it. Until one is known, every error means "not checked".
pub const MAYBE_NO_ROUTER: &str = "DSM also fails here when no router is set up in Control Panel > \
                                   External Access > Router Configuration; look there";

pub fn router_rules(dsm: &dyn Dsm) -> Result<Vec<Value>> {
    let v = dsm.call(&Call::read(ROUTER, "load").version(1))?;
    let rules = v.as_array().or_else(|| v["rules"].as_array());
    rules
        .cloned()
        .ok_or_else(|| Error::failed("cannot read DSM's list of router rules"))
}

/// The key that switches a router rule on; its name is not documented.
pub fn router_switch(rule: &Value) -> Option<&'static str> {
    ["enable", "enabled", "rule_enable"]
        .into_iter()
        .find(|k| flag(&rule[*k]).is_some())
}

/// A rule whose switch is not understood counts as on.
pub fn router_rule_on(rule: &Value) -> bool {
    router_switch(rule).is_none_or(|k| flag(&rule[k]) == Some(true))
}

pub fn autoblock(dsm: &dyn Dsm) -> Result<(bool, Value)> {
    let call = Call::read(AUTOBLOCK, "get");
    let v = dsm.call(&call)?;
    Ok((need_flag(&v, "enable", &call)?, v))
}

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    /// `normal`, `now` (disabled) or a date.
    pub expired: String,
}

impl User {
    pub fn enabled(&self) -> bool {
        self.expired == "normal"
    }
}

pub fn users(dsm: &dyn Dsm) -> Result<Vec<User>> {
    let v = dsm.call(
        &Call::read("SYNO.Core.User", "list")
            .version(1)
            .arg("type", "local")
            .arg("offset", 0)
            .arg("limit", -1)
            .arg("additional", vec!["expired"]),
    )?;
    if !v["users"].is_array() {
        return Err(Error::failed("DSM returned no list of users"));
    }
    Ok(list(&v, "users")
        .iter()
        .map(|u| User {
            name: text(u, "name"),
            expired: match text(u, "expired") {
                e if e.is_empty() => text(&u["additional"], "expired"),
                e => e,
            },
        })
        .collect())
}

/// Local accounts in the group `administrators`.
pub fn administrators(dsm: &dyn Dsm) -> Result<Vec<String>> {
    let v = dsm.call(
        &Call::read("SYNO.Core.Group.Member", "list")
            .version(1)
            .arg("group", "administrators")
            .arg("ingroup", true)
            .arg("offset", 0)
            .arg("limit", -1),
    )?;
    Ok(list(&v, "users")
        .iter()
        .filter(|u| flag(&u["ingroup"]) != Some(false))
        .map(|u| text(u, "name"))
        .collect())
}

/// The NAS's own addresses: interfaces, PPPoE and IPv6.
pub fn own_addresses(dsm: &dyn Dsm) -> Result<Vec<IpAddr>> {
    let interfaces = dsm.call(&Call::read("SYNO.Core.Network.Interface", "list"))?;
    let mut out = Vec::new();
    collect_addresses(&interfaces, &mut out);
    if out.is_empty() {
        return Err(Error::failed("DSM returned no address of the NAS"));
    }
    match dsm.call(&Call::read("SYNO.Core.Network.PPPoE", "list")) {
        Ok(v) => collect_addresses(&v, &mut out),
        Err(e) if e.is_unsupported() => {}
        Err(e) => return Err(e),
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn collect_addresses(v: &Value, out: &mut Vec<IpAddr>) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| collect_addresses(v, out)),
        Value::Object(o) => {
            for (key, v) in o {
                match v {
                    // `gateway`, `dns` and `mask` hold addresses too, but not the NAS's own.
                    Value::String(s) if matches!(key.as_str(), "ip" | "ipv6" | "address") => {
                        push_address(s, out);
                    }
                    Value::Array(a) if key == "ipv6" => {
                        for s in a.iter().filter_map(Value::as_str) {
                            push_address(s, out);
                        }
                        a.iter().for_each(|v| collect_addresses(v, out));
                    }
                    Value::Array(_) | Value::Object(_) => collect_addresses(v, out),
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn push_address(text: &str, out: &mut Vec<IpAddr>) {
    let ip = text.split('/').next().unwrap_or_default().trim();
    if let Ok(ip) = ip.parse::<IpAddr>()
        && !ip.is_unspecified()
    {
        out.push(ip.to_canonical());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    #[test]
    fn addresses_of_the_nas_without_gateways() {
        let dsm = FakeDsm::new()
            .on(
                "SYNO.Core.Network.Interface",
                "list",
                json!([
                    {"ifname": "eth0", "ip": "192.168.1.10", "mask": "255.255.255.0",
                     "gateway": "192.168.1.1", "ipv6": ["fe80::1/64"]},
                    {"ifname": "eth1", "ip": "0.0.0.0"},
                ]),
            )
            .on(
                "SYNO.Core.Network.PPPoE",
                "list",
                json!([{"ifname": "pppoe", "ip": "203.0.113.9"}]),
            );
        let got: Vec<_> = own_addresses(&dsm)
            .unwrap()
            .iter()
            .map(|a| a.to_string())
            .collect();
        assert_eq!(got, ["192.168.1.10", "203.0.113.9", "fe80::1"]);
        let dsm = dsm.fails("SYNO.Core.Network.PPPoE", "list", 105);
        assert!(own_addresses(&dsm).is_err());
    }

    #[test]
    fn no_error_means_that_there_are_no_router_rules() {
        for code in [102, 105, 117, 400, 6000] {
            assert!(router_rules(&FakeDsm::new().fails(ROUTER, "load", code)).is_err());
        }
        let none = FakeDsm::new().on(ROUTER, "load", json!({"rules": []}));
        assert!(router_rules(&none).unwrap().is_empty());
    }

    #[test]
    fn a_missing_switch_is_an_error() {
        let dsm = FakeDsm::new().on(QUICKCONNECT, "get", json!({}));
        assert!(quickconnect(&dsm).is_err());
        assert!(router_rule_on(&json!({"router_port": 5001})));
        assert!(!router_rule_on(&json!({"enable": "no"})));
    }
}
