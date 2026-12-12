//! `nasctl exposure`: which ports answer on the NAS's LAN address and on its public address.
//! Only TCP connects are made; nothing is sent to what answers.
use super::finding::{Finding, Level, render, verdict, worst};
use super::net_probe::{PortState, connect, parallel};
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::outcome::Outcome;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {}

#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub port: u16,
    pub name: &'static str,
    /// Open on the public address: `Failure` for services that must never face the internet,
    /// `Warning` for the others, `Note` for web ports that are often meant to be there.
    pub public: Level,
}

pub const PORTS: [Spec; 18] = [
    Spec {
        port: 21,
        name: "FTP",
        public: Level::Failure,
    },
    Spec {
        port: 22,
        name: "SSH / SFTP",
        public: Level::Warning,
    },
    Spec {
        port: 23,
        name: "Telnet",
        public: Level::Failure,
    },
    Spec {
        port: 80,
        name: "HTTP (web station / redirect)",
        public: Level::Note,
    },
    Spec {
        port: 111,
        name: "RPC portmapper (NFS)",
        public: Level::Failure,
    },
    Spec {
        port: 139,
        name: "NetBIOS / SMB",
        public: Level::Failure,
    },
    Spec {
        port: 443,
        name: "HTTPS (web station / reverse proxy)",
        public: Level::Note,
    },
    Spec {
        port: 445,
        name: "SMB",
        public: Level::Failure,
    },
    Spec {
        port: 548,
        name: "AFP",
        public: Level::Failure,
    },
    Spec {
        port: 873,
        name: "rsync",
        public: Level::Failure,
    },
    Spec {
        port: 2049,
        name: "NFS",
        public: Level::Failure,
    },
    Spec {
        port: 3260,
        name: "iSCSI",
        public: Level::Failure,
    },
    Spec {
        port: 5000,
        name: "DSM (HTTP)",
        public: Level::Warning,
    },
    Spec {
        port: 5001,
        name: "DSM (HTTPS)",
        public: Level::Warning,
    },
    Spec {
        port: 5005,
        name: "WebDAV",
        public: Level::Warning,
    },
    Spec {
        port: 5006,
        name: "WebDAV (HTTPS)",
        public: Level::Warning,
    },
    Spec {
        port: 6690,
        name: "Synology Drive",
        public: Level::Warning,
    },
    Spec {
        port: 6281,
        name: "Synology Drive (sync)",
        public: Level::Warning,
    },
];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PortResult {
    pub port: u16,
    pub service: &'static str,
    pub state: PortState,
    /// How bad an open port is on the public address.
    #[serde(skip)]
    pub rating: Level,
}

pub fn probe(ip: IpAddr, specs: &[Spec], timeout: Duration) -> Vec<PortResult> {
    parallel(specs, 16, |s| PortResult {
        port: s.port,
        service: s.name,
        state: connect(ip, s.port, timeout),
        rating: s.public,
    })
}

fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || (o[0] == 100 && o[1] & 0xc0 == 64))
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_unique_local()
                || a.is_unicast_link_local())
        }
    }
}

/// The first public address in a PPPoE answer; the field names are not documented, so every
/// string under a key that mentions `ip` is tried.
fn reported_address(v: &Value) -> Option<IpAddr> {
    match v {
        Value::Object(m) => m.iter().find_map(|(k, c)| {
            let from_key = k
                .to_lowercase()
                .contains("ip")
                .then(|| c.as_str())
                .flatten()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .filter(|ip| is_public(*ip));
            from_key.or_else(|| reported_address(c))
        }),
        Value::Array(a) => a.iter().find_map(reported_address),
        _ => None,
    }
}

#[derive(Debug)]
pub enum Public {
    Configured(IpAddr),
    Reported(IpAddr),
    /// No address is known; the text says why and what to do.
    Unknown(String),
    Unreadable(Error),
}

fn resolve(text: &str) -> Result<IpAddr> {
    let t = text.trim();
    t.parse().or_else(|_| {
        (t, 0)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .map(|a| a.ip())
            .ok_or_else(|| {
                Error::Usage(format!("cannot resolve {t:?} (nas.public_ip / nas.lan_ip)"))
            })
    })
}

pub fn public_address(ctx: &Ctx) -> Result<Public> {
    let configured = ctx.config.nas.public_ip.trim();
    if !configured.is_empty() {
        return Ok(Public::Configured(resolve(configured)?));
    }
    // Read only; asks the NAS for the address it holds on a PPPoE link.
    match ctx.dsm.call(&Call::read("SYNO.Core.Network.PPPoE", "list")) {
        Ok(v) => Ok(match reported_address(&v) {
            Some(ip) => Public::Reported(ip),
            None => Public::Unknown(
                "the NAS reports no public address (no PPPoE link); set nas.public_ip to test one"
                    .into(),
            ),
        }),
        Err(e) if e.is_unsupported() => Ok(Public::Unknown(
            "the NAS reports no public address; set nas.public_ip to test one".into(),
        )),
        Err(e) => Ok(Public::Unreadable(e)),
    }
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    exposure(ctx, &PORTS)
}

fn exposure(ctx: &Ctx, specs: &[Spec]) -> Result<Outcome> {
    let lan = ctx.config.nas.lan_ip.trim();
    if lan.is_empty() {
        return Err(Error::need(
            "nas.lan_ip is not set: nasctl does not know which address to test",
            &["nas.lan_ip"],
        ));
    }
    let lan_ip = resolve(lan)?;
    let public = public_address(ctx)?;
    let timeout = Duration::from_secs(ctx.config.nas.connect_timeout_secs.clamp(1, 30));
    let mut findings = Vec::new();
    let mut data = json!({});

    let lan_result = probe(lan_ip, specs, timeout);
    findings.extend(report(&lan_result, "lan", false));
    data["lan"] = json!({"address": lan_ip, "ports": lan_result});

    let mut intro = String::new();
    match &public {
        Public::Configured(ip) | Public::Reported(ip) => {
            let r = probe(*ip, specs, timeout);
            findings.extend(report(&r, "public", true));
            data["public"] = json!({"address": ip, "source": if matches!(public, Public::Configured(_)) { "config" } else { "nas" }, "ports": r});
            intro += "A test from inside the LAN against the public address can give a wrong result: many routers do not loop connections back (NAT loopback), so a port can look closed here and still be open from the internet, and some routers answer for themselves. Test from outside the network to be sure.\n";
        }
        Public::Unknown(why) => {
            findings.push(Finding::new(
                Level::Note,
                "public",
                "public address",
                format!("not tested: {why}"),
            ));
            data["public"] = json!({"tested": false, "reason": why});
        }
        Public::Unreadable(e) => {
            findings.push(Finding::new(
                Level::Unreadable,
                "public",
                "public address",
                format!("not tested: could not ask the NAS for it: {e}"),
            ));
            data["public"] = json!({"tested": false, "reason": e.to_string()});
        }
    }
    let level = worst(&findings);
    data["level"] = json!(level);
    data["findings"] = json!(findings);
    let text = format!(
        "{}\n\n{intro}{}\nOnly TCP connects were made. A port that did not answer is not proven closed.\n",
        verdict(level),
        render(&findings)
    );
    Ok(Outcome::new(data, text).with_exit(level.exit()))
}

/// One finding per open port and one line for the rest. Nothing is ever `Ok`: a port that did not
/// answer from here says nothing about other places.
fn report(results: &[PortResult], area: &str, public: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in results.iter().filter(|r| r.state == PortState::Open) {
        let level = if public { r.rating } else { Level::Note };
        let detail = match (public, level) {
            (true, Level::Failure) => {
                "answers from the public address; this service should not face the internet"
            }
            (true, Level::Warning) => {
                "answers from the public address; make sure that is intended and protected"
            }
            (true, _) => "answers from the public address (often intended)",
            _ => "answers on the LAN address",
        };
        out.push(Finding::new(
            level,
            area,
            format!("{} {}", r.port, r.service),
            detail,
        ));
    }
    let silent = results
        .iter()
        .filter(|r| r.state != PortState::Open)
        .count();
    let unreachable = results
        .iter()
        .filter(|r| r.state == PortState::Unreachable)
        .count();
    out.push(Finding::new(
        Level::Note,
        area,
        format!("{silent} other ports"),
        if unreachable == results.len() && !results.is_empty() {
            "the address could not be reached at all; nothing is known about its ports".to_string()
        } else {
            "refused or did not answer from here; this does not prove they are closed elsewhere"
                .to_string()
        },
    ));
    if let Some(f) = out
        .last_mut()
        .filter(|_| unreachable == results.len() && !results.is_empty())
    {
        f.level = Level::Unreadable;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use std::net::TcpListener;

    fn spec(port: u16, level: Level) -> Spec {
        Spec {
            port,
            name: "test service",
            public: level,
        }
    }

    fn ctx_for(d: &FakeDsm, lan: &str, public: &str) -> Ctx {
        let mut ctx = d.ctx();
        ctx.config.nas.lan_ip = lan.into();
        ctx.config.nas.public_ip = public.into();
        ctx.config.nas.connect_timeout_secs = 1;
        ctx
    }

    #[test]
    fn open_ports_on_the_public_address_are_rated_and_the_caveat_is_said() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = l.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let d = FakeDsm::new();
        let ctx = ctx_for(&d, "127.0.0.1", "127.0.0.1");
        let o = exposure(
            &ctx,
            &[spec(open, Level::Failure), spec(closed, Level::Failure)],
        )
        .unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["public"]["source"], "config");
        assert!(o.text.contains("NAT loopback"), "{}", o.text);
        assert!(o.text.contains("not proven closed"));
        let f = o.data["findings"].as_array().unwrap();
        assert!(
            f.iter()
                .any(|x| x["area"] == "public" && x["level"] == "failure")
        );
        assert!(f.iter().any(|x| x["area"] == "lan" && x["level"] == "note"));
        assert!(
            f.iter().all(|x| x["level"] != "ok"),
            "nothing here is ever good news"
        );
        assert!(
            d.calls().is_empty(),
            "a configured public address needs no question to the NAS"
        );
    }

    #[test]
    fn the_public_address_is_only_taken_from_config_or_the_nas() {
        let d = FakeDsm::new().on(
            "SYNO.Core.Network.PPPoE",
            "list",
            json!({"pppoes": [{"ifname": "pppoe", "ip": "10.0.0.2"}, {"ip_addr": "203.0.113.9"}]}),
        );
        let ctx = ctx_for(&d, "192.0.2.10", "");
        assert!(
            matches!(public_address(&ctx).unwrap(), Public::Reported(ip) if ip.to_string() == "203.0.113.9")
        );
        let d = FakeDsm::new().on("SYNO.Core.Network.PPPoE", "list", json!({"pppoes": []}));
        assert!(matches!(
            public_address(&ctx_for(&d, "192.0.2.10", "")).unwrap(),
            Public::Unknown(_)
        ));
        let d = FakeDsm::new().fails("SYNO.Core.Network.PPPoE", "list", 105);
        assert!(matches!(
            public_address(&ctx_for(&d, "192.0.2.10", "")).unwrap(),
            Public::Unreadable(_)
        ));
        let d = FakeDsm::new();
        assert!(matches!(
            public_address(&ctx_for(&d, "192.0.2.10", "")).unwrap(),
            Public::Unknown(_)
        ));
    }

    #[test]
    fn nothing_is_tested_without_a_lan_address() {
        let e = exposure(&ctx_for(&FakeDsm::new(), "", ""), &[]).unwrap_err();
        assert_eq!(e.exit_code(), 3);
    }

    #[test]
    fn untested_public_side_is_stated_and_not_ok() {
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let d = FakeDsm::new();
        let o = exposure(
            &ctx_for(&d, "127.0.0.1", ""),
            &[spec(closed, Level::Warning)],
        )
        .unwrap();
        assert!(o.text.contains("not tested"), "{}", o.text);
        assert_eq!(o.data["public"]["tested"], false);
        assert_eq!(d.calls().len(), 1);
        assert!(
            !is_public("10.1.2.3".parse().unwrap()) && !is_public("100.64.0.1".parse().unwrap())
        );
        assert!(is_public("203.0.113.9".parse().unwrap()));
    }
}
