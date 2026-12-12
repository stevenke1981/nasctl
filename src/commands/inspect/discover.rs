//! `nasctl discover`: Synology devices on the local network, and whether DSM runs on them.
//!
//! No sign-in. Per address only TCP connects to 5000 and 5001 are made, and for an open 5000
//! two plain HTTP GETs on well-known paths. An open port 5000 proves nothing (AirPlay uses it
//! too), so a device is only listed when it answers like DSM or like the Web Assistant.
use super::finding::Level;
use super::net_probe::{PortState, connect, parallel};
use crate::config::parse_network;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe, table};
use ipnet::{IpNet, Ipv4Net};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Network to search, e.g. 192.168.1.0/24 (private networks only, at most 4096 addresses).
    /// Default: the /24 around this computer's address.
    #[arg(long, value_name = "CIDR")]
    pub subnet: Option<String>,
}

const MAX_ADDRESSES: u32 = 4096;
const THREADS: usize = 64;
const CONNECT: Duration = Duration::from_millis(800);
const HTTP: Duration = Duration::from_secs(2);
/// The answers are small; anything longer is not what is looked for.
const MAX_BODY: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Answers the DSM Web API.
    DsmRunning,
    /// Answers as the Web Assistant, so DSM is not running.
    DsmNotRunning,
    /// Port 5000 redirects (to 5001 with a certificate nobody checked); nothing else was sent.
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Device {
    pub address: IpAddr,
    pub state: State,
    pub ports: Vec<u16>,
    /// Web Assistant only.
    pub model: Option<String>,
    /// Web Assistant only: `sys_migrat`, `sys_crash` ...
    pub status: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Ports {
    pub http: u16,
    pub https: u16,
}

pub const DSM_PORTS: Ports = Ports {
    http: 5000,
    https: 5001,
};

/// The address this computer uses towards the LAN. A UDP "connect" only picks the route; no
/// packet is sent.
fn local_address() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    }
}

fn allowed(net: &Ipv4Net) -> bool {
    let ok = |a: Ipv4Addr| a.is_private() || a.is_link_local() || a.is_loopback();
    ok(net.network()) && ok(net.broadcast())
}

fn target_net(subnet: Option<&str>) -> Result<Ipv4Net> {
    let net = match subnet {
        Some(s) => match parse_network(s)? {
            IpNet::V4(n) => n,
            IpNet::V6(_) => return Err(Error::Usage("--subnet must be an IPv4 network".into())),
        },
        None => {
            let ip = local_address().ok_or_else(|| {
                Error::need(
                    "cannot tell which network this computer is on; give --subnet",
                    &["subnet"],
                )
            })?;
            Ipv4Net::new(ip, 24)
                .map_err(|e| Error::failed(e.to_string()))?
                .trunc()
        }
    };
    if !allowed(&net) {
        return Err(Error::Usage(format!(
            "{net} is not a private network; discover only searches private networks"
        )));
    }
    let size = 1u64 << (32 - u32::from(net.prefix_len()));
    if size > u64::from(MAX_ADDRESSES) {
        return Err(Error::Usage(format!(
            "{net} has {size} addresses; at most {MAX_ADDRESSES} (a /20) are searched at once"
        )));
    }
    Ok(net)
}

fn short(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.chars().take(64).collect())
}

fn body(resp: reqwest::blocking::Response) -> Option<Value> {
    let mut text = String::new();
    resp.take(MAX_BODY).read_to_string(&mut text).ok()?;
    serde_json::from_str(&text).ok()
}

/// Classifies one host that has `ports.http` open. `None`: not a Synology answer.
fn identify(
    client: &Client,
    ip: IpAddr,
    http: u16,
) -> Option<(State, Option<String>, Option<String>)> {
    let base = format!("http://{ip}:{http}");
    let api = client
        .get(format!(
            "{base}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth"
        ))
        .send()
        .ok()?;
    if api.status().is_redirection() {
        return Some((State::Unverified, None, None));
    }
    if body(api).is_some_and(|v| v["success"] == true) {
        return Some((State::DsmRunning, None, None));
    }
    let state = client
        .get(format!("{base}/webman/get_state.cgi"))
        .send()
        .ok()?;
    let v = body(state)?;
    let info = &v["data"]["dsinfo"];
    if !info.is_object() {
        return None;
    }
    let pick = |k: &str| short(&info[k]).or_else(|| short(&v["data"][k]));
    Some((State::DsmNotRunning, pick("model"), pick("status")))
}

/// Looks at every address; only devices that answer like a Synology are returned.
pub fn scan(hosts: &[IpAddr], ports: Ports) -> Vec<Device> {
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(HTTP)
        .connect_timeout(HTTP)
        .user_agent("nasctl-discover")
        .build();
    let Ok(client) = client else {
        return Vec::new();
    };
    parallel(hosts, THREADS, |ip| {
        let http = connect(*ip, ports.http, CONNECT) == PortState::Open;
        let https = connect(*ip, ports.https, CONNECT) == PortState::Open;
        let open: Vec<u16> = [(http, ports.http), (https, ports.https)]
            .into_iter()
            .filter_map(|(o, p)| o.then_some(p))
            .collect();
        if open.is_empty() {
            return None;
        }
        let (state, model, status) = if http {
            identify(&client, *ip, ports.http)?
        } else {
            // Only the HTTPS port: its certificate is self-signed, so nothing more is sent.
            (State::Unverified, None, None)
        };
        Some(Device {
            address: *ip,
            state,
            ports: open,
            model,
            status,
        })
    })
    .into_iter()
    .flatten()
    .collect()
}

fn level(d: &Device) -> Level {
    match (d.state, d.status.as_deref()) {
        (State::DsmRunning, _) => Level::Ok,
        (State::DsmNotRunning, Some(s)) if s.contains("crash") => Level::Failure,
        (State::DsmNotRunning, _) => Level::Warning,
        (State::Unverified, _) => Level::Note,
    }
}

fn meaning(d: &Device) -> String {
    match d.state {
        State::DsmRunning => "DSM is running".into(),
        State::DsmNotRunning => match d.status.as_deref() {
            Some(s) if s.contains("migrat") => "DSM is NOT running: the Web Assistant offers a migration or reinstall. Do not install or initialize anything until you know what is on the disks".into(),
            Some(s) if s.contains("crash") => "DSM is NOT running: the system partition is reported crashed. Do not initialize or reinstall; your data may still be intact".into(),
            _ => "DSM is NOT running: the device answers as the Web Assistant".into(),
        },
        State::Unverified => "a web service answers on the DSM ports, but it was not checked further (HTTPS with an unchecked certificate); it may or may not be DSM".into(),
    }
}

pub fn run(_ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let net = target_net(args.subnet.as_deref())?;
    let hosts: Vec<IpAddr> = net.hosts().map(IpAddr::V4).collect();
    eprintln!(
        "Searching {net} ({} addresses) on ports 5000 and 5001 ...",
        hosts.len()
    );
    let found = scan(&hosts, DSM_PORTS);
    Ok(report(&net.to_string(), hosts.len(), found))
}

fn report(net: &str, searched: usize, found: Vec<Device>) -> Outcome {
    let worst = found.iter().map(level).min().unwrap_or(Level::Ok);
    let mut text = format!(
        "Searched {net} ({searched} addresses), ports 5000 and 5001 only. A device that is off, on another network, or that uses other ports is not listed.\n\n"
    );
    if found.is_empty() {
        text += "No Synology device answered.\n";
    } else {
        let mut rows = vec![
            ["ADDRESS", "STATE", "MODEL", "WEB ASSISTANT STATUS", "PORTS"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(found.iter().map(|d| {
            vec![
                d.address.to_string(),
                format!("{:?}", d.state),
                d.model.clone().unwrap_or_default(),
                d.status.clone().unwrap_or_default(),
                d.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ]
        }));
        text += &table(&rows);
        for d in &found {
            text += &format!("{}: {}\n", d.address, safe(&meaning(d)));
        }
    }
    Outcome::new(
        json!({"network": net, "searched": searched, "devices": found}),
        text,
    )
    .with_exit(worst.exit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// A tiny HTTP server on 127.0.0.1 answering by path; returns its port.
    fn serve(routes: &'static [(&'static str, &'static str)]) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in l.incoming().flatten() {
                let mut r = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let reply = routes.iter().find(|(p, _)| path.starts_with(p)).map_or(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    |(_, answer)| answer.to_string(),
                );
                let mut s = stream;
                let _ = s.write_all(reply.as_bytes());
            }
        });
        port
    }

    fn json_reply(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn lo() -> Vec<IpAddr> {
        vec!["127.0.0.1".parse().unwrap()]
    }

    fn closed() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn a_running_dsm_is_recognized_by_its_api() {
        let reply: &'static str = Box::leak(json_reply(r#"{"success":true}"#).into_boxed_str());
        let port = serve(Box::leak(Box::new([("/webapi/query.cgi", reply)])));
        let found = scan(
            &lo(),
            Ports {
                http: port,
                https: closed(),
            },
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].state, State::DsmRunning);
        assert_eq!(found[0].ports, vec![port]);
        assert_eq!(report("x", 1, found).exit, 0);
    }

    #[test]
    fn a_device_without_dsm_is_found_through_the_web_assistant() {
        let state: &'static str = Box::leak(
            json_reply(r#"{"success":true,"data":{"dsinfo":{"status":"sys_crash","model":"DS920+","serial":"SN-SECRET","mac":"00:11:32:aa:bb:cc"}}}"#)
                .into_boxed_str(),
        );
        let api: &'static str = Box::leak(json_reply(r#"{"success":false}"#).into_boxed_str());
        let port = serve(Box::leak(Box::new([
            ("/webapi/query.cgi", api),
            ("/webman/get_state.cgi", state),
        ])));
        let found = scan(
            &lo(),
            Ports {
                http: port,
                https: closed(),
            },
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].state, State::DsmNotRunning);
        assert_eq!(found[0].model.as_deref(), Some("DS920+"));
        let o = report("x", 1, found);
        assert_eq!(o.exit, 1);
        assert!(
            o.text.contains("sys_crash") && o.text.contains("may still be intact"),
            "{}",
            o.text
        );
        let all = format!("{} {}", o.text, o.data);
        assert!(
            !all.contains("SN-SECRET") && !all.contains("aa:bb:cc"),
            "serial and MAC are never shown"
        );
    }

    #[test]
    fn something_that_is_not_synology_is_not_listed() {
        // An AirPlay-like service: port open, nothing Synology on the paths.
        let port = serve(Box::leak(Box::new([])));
        assert!(
            scan(
                &lo(),
                Ports {
                    http: port,
                    https: closed()
                }
            )
            .is_empty()
        );
        let nothing = scan(
            &lo(),
            Ports {
                http: closed(),
                https: closed(),
            },
        );
        assert!(nothing.is_empty());
        assert_eq!(report("x", 1, nothing).exit, 0);
    }

    #[test]
    fn a_redirect_is_reported_without_sending_anything_else() {
        let redirect: &'static str = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://127.0.0.1:5001/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let port = serve(Box::leak(Box::new([("/", redirect)])));
        let found = scan(
            &lo(),
            Ports {
                http: port,
                https: closed(),
            },
        );
        assert_eq!(found[0].state, State::Unverified);
        let o = report("x", 1, found);
        assert!(o.text.contains("not checked further"));
    }

    #[test]
    fn only_small_private_networks_are_searched() {
        assert!(target_net(Some("192.168.1.0/24")).is_ok());
        assert!(target_net(Some("10.0.0.0/20")).is_ok());
        for bad in [
            "10.0.0.0/19",
            "8.8.8.0/24",
            "203.0.113.0/24",
            "2001:db8::/64",
            "nonsense",
            "0.0.0.0/0",
        ] {
            assert!(target_net(Some(bad)).is_err(), "{bad}");
        }
        let o = run(
            &FakeDsm::new().ctx(),
            &Args {
                subnet: Some("127.0.0.1/32".into()),
            },
        )
        .unwrap();
        assert_eq!(o.data["searched"], 1);
    }
}
