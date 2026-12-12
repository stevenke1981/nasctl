use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, text};
use crate::outcome::{Outcome, safe, table};
use crate::root::RootJob;
use ipnet::Ipv4Net;
use plan::Change;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

mod plan;
mod script;
#[cfg(test)]
mod tests;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

/// A change is checked on the NAS itself (address, default route, answer of the gateway) and
/// taken back there when the check fails, also when the connection to this computer is lost.
/// It needs `deploy.stage_dir`.
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Show interfaces, gateway and DNS servers
    Show,
    /// Give an interface a fixed IPv4 address
    Static {
        /// Name from `net show`, e.g. `eth0`
        iface: String,
        #[arg(value_name = "IP/PREFIX")]
        address: Ipv4Net,
        /// Becomes the default gateway of the NAS
        #[arg(long, value_name = "IP")]
        gateway: Ipv4Addr,
        #[arg(long, value_name = "IP")]
        dns: Ipv4Addr,
    },
    /// Let an interface get its IPv4 address from the DHCP server
    Dhcp { iface: String },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => Ok(show(&Network::load(ctx.dsm.as_ref())?)),
        Command::Static {
            iface,
            address,
            gateway,
            dns,
        } => change(ctx, iface, Change::fixed(*address, *gateway, *dns)?),
        Command::Dhcp { iface } => change(ctx, iface, Change::Dhcp),
    }
}

#[derive(Debug, Clone, Serialize)]
struct Interface {
    name: String,
    ip: String,
    mask: String,
    dhcp: bool,
    kind: String,
    status: String,
}

#[derive(Debug, Clone, Default, Serialize)]
struct Network {
    interfaces: Vec<Interface>,
    gateway: String,
    gateway_interface: String,
    dns: Vec<String>,
    /// Names of PPPoE connections that are up.
    pppoe: Vec<String>,
    unreadable: Vec<String>,
}

impl Network {
    fn load(dsm: &dyn Dsm) -> Result<Self> {
        let answer = dsm.call(&Call::read("SYNO.Core.Network.Interface", "list").version(1))?;
        let records = answer
            .as_array()
            .ok_or_else(|| Error::failed("DSM's list of interfaces is not readable"))?;
        let mut result = Network {
            interfaces: records
                .iter()
                .map(|i| Interface {
                    name: text(i, "ifname"),
                    ip: text(i, "ip"),
                    mask: text(i, "mask"),
                    dhcp: i["use_dhcp"] == true,
                    kind: text(i, "type"),
                    status: text(i, "status"),
                })
                .collect(),
            ..Network::default()
        };
        match dsm.call(&Call::read("SYNO.Core.Network", "get").version(1)) {
            Ok(v) => {
                result.gateway = text(&v, "gateway");
                result.gateway_interface = text(&v["gateway_info"], "ifname");
                result.dns = ["dns_primary", "dns_secondary"]
                    .iter()
                    .map(|k| text(&v, k))
                    .filter(|d| !d.is_empty())
                    .collect();
            }
            Err(e) => result.unreadable.push(format!("gateway and DNS: {e}")),
        }
        match dsm.call(&Call::read("SYNO.Core.Network.PPPoE", "list").version(1)) {
            Ok(v) => {
                let records = v.as_array().map_or(list(&v, "pppoes"), Vec::as_slice);
                let up = |p: &&Value| text(p, "status") == "connected";
                let name = |p| {
                    let real = text(p, "real_ifname");
                    format!("{} {real}", text(p, "ifname")).trim().to_string()
                };
                result.pppoe = records.iter().filter(up).map(name).collect();
            }
            Err(e) if e.is_unsupported() => {}
            Err(e) => result.unreadable.push(format!("PPPoE: {e}")),
        }
        Ok(result)
    }
    fn find(&self, name: &str) -> Result<&Interface> {
        self.interfaces
            .iter()
            .find(|i| i.name == name)
            .ok_or_else(|| Error::failed(format!("the NAS has no interface {name}")))
    }
}

fn show(n: &Network) -> Outcome {
    let mut rows = vec![
        ["INTERFACE", "STATUS", "ADDRESS", "MASK", "FROM", "TYPE"]
            .map(String::from)
            .to_vec(),
    ];
    rows.extend(n.interfaces.iter().map(|i| {
        vec![
            i.name.clone(),
            i.status.clone(),
            i.ip.clone(),
            i.mask.clone(),
            if i.dhcp { "DHCP" } else { "fixed" }.into(),
            i.kind.clone(),
        ]
    }));
    let mut out = table(&rows);
    let mut line = |name: &str, value: String| {
        if !value.trim().is_empty() {
            out += &format!("{name}  {}\n", safe(&value));
        }
    };
    line(
        "gateway",
        format!("{} {}", n.gateway, n.gateway_interface)
            .trim()
            .into(),
    );
    line("dns    ", n.dns.join(", "));
    line("pppoe  ", n.pppoe.join(", "));
    for u in &n.unreadable {
        line("UNREADABLE", u.clone());
    }
    Outcome::new(n, out).with_exit(u8::from(!n.unreadable.is_empty()))
}

/// Whether `origin` (`https://host:port`) is this address. `None`: it is a name, so unknown.
fn connected_to(origin: &str, ip: &str) -> Option<bool> {
    let host = origin.split("://").last()?.split('/').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    let host: IpAddr = host.parse().ok()?;
    Some(
        ip.parse::<IpAddr>()
            .is_ok_and(|ip| ip == host.to_canonical()),
    )
}

fn plan(n: &Network, i: &Interface, change: &Change, connected: Option<bool>) -> String {
    let from = if i.dhcp { "DHCP" } else { "fixed" };
    let mut out = format!(
        "{}: {} {} ({from})",
        safe(&i.name),
        safe(&i.ip),
        safe(&i.mask)
    );
    out += &match change {
        Change::Static { net, gateway, dns } => format!(
            " -> {net} (fixed)\ndefault gateway: {} {} -> {gateway} {}\nDNS server: {} -> {dns}\n",
            safe(&n.gateway),
            safe(&n.gateway_interface),
            safe(&i.name),
            safe(&n.dns.join(", ")),
        ),
        Change::Dhcp => " -> address, gateway and DNS server from the DHCP server\n".into(),
    };
    if let Change::Static { net, .. } = change {
        for other in n.interfaces.iter().filter(|o| o.name != i.name) {
            if other.ip.parse::<Ipv4Addr>().is_ok_and(|a| net.contains(&a)) {
                out += &format!(
                    "WARNING: {} ({}) is in the same subnet\n",
                    safe(&other.name),
                    safe(&other.ip)
                );
            }
        }
    }
    out += match connected {
        Some(true) => {
            "WARNING: nasctl is connected to this address. The connection will break and shared \
             folders will disconnect.\n"
        }
        None => {
            "WARNING: if you reach the NAS through this interface, the connection will break and \
             shared folders will disconnect.\n"
        }
        Some(false) => "",
    };
    out + "The NAS checks the new setup itself and restores the old one when it does not work.\n"
}

fn change(ctx: &Ctx, name: &str, change: Change) -> Result<Outcome> {
    plan::check_name(name)?;
    let dsm = ctx.dsm.as_ref();
    let before = Network::load(dsm)?;
    let iface = before.find(name)?;
    if before.pppoe.iter().any(|p| p.split(' ').any(|w| w == name)) {
        return Err(Error::failed(format!("{name} carries a PPPoE connection")));
    }
    match &change {
        Change::Dhcp if iface.dhcp => {
            let text = format!("{name} already uses DHCP; nothing was changed\n");
            return Ok(Outcome::new(
                json!({"changed": false, "interface": iface}),
                text,
            ));
        }
        Change::Static { net, .. } => {
            let same = |i: &&Interface| i.name != name && i.ip == net.addr().to_string();
            if let Some(other) = before.interfaces.iter().find(same) {
                return Err(Error::failed(format!(
                    "{} already has the address {}",
                    safe(&other.name),
                    net.addr()
                )));
            }
        }
        Change::Dhcp => {}
    }
    let connected = connected_to(&dsm.session()?.origin, &iface.ip);
    let plan = plan(&before, iface, &change, connected);
    ctx.confirm(&format!("{plan}Change {name}?"))?;
    if connected != Some(false) {
        eprintln!(
            "nasctl: the connection may break now. The NAS goes on without it; nasctl waits up to {} \
             minutes for its report",
            script::TIMEOUT_SECS / 60 + 2
        );
    }
    let job = RootJob {
        label: "net".into(),
        script: script::render(name, &change),
        timeout_secs: script::TIMEOUT_SECS,
    };
    let o = ctx
        .root
        .run(dsm, &ctx.config, &job)
        .map_err(|e| lost(e, &change))?;
    let log = super::safe_lines(&o.output);
    match o.exit {
        0 => {}
        script::REFUSED => return Err(Error::failed(log.trim())),
        script::RESTORED => {
            return Err(Error::failed(format!(
                "the change did not work and the old setup is back:\n{log}"
            )));
        }
        script::NOT_RESTORED => {
            return Err(Error::failed(format!(
                "the change did not work and the old setup could NOT be restored completely; \
                 check the NAS now:\n{log}"
            )));
        }
        n => {
            return Err(Error::failed(format!(
                "the network script ended with status {n}; check `net show`:\n{log}"
            )));
        }
    }
    let after = Network::load(dsm).map_err(|e| lost(e, &change))?;
    let now = after.find(name)?;
    let differs = match &change {
        Change::Static { net, gateway, dns } => {
            now.dhcp
                || now.ip != net.addr().to_string()
                || after.gateway != gateway.to_string()
                || after.dns.first() != Some(&dns.to_string())
        }
        Change::Dhcp => !now.dhcp,
    };
    let mut shown = show(&after);
    if differs {
        shown.text += "WARNING: the NAS passed its own check, but DSM shows another setup\n";
        shown.exit = 1;
    }
    shown.data =
        json!({"changed": true, "as_planned": !differs, "network": after, "log": o.output});
    Ok(shown)
}

/// Adds what to expect when the NAS stopped answering.
fn lost(e: Error, change: &Change) -> Error {
    let Error::Unreachable(m) = e else { return e };
    let place = match change {
        Change::Static { net, .. } => format!("at {}", net.addr()),
        Change::Dhcp => "at the address the DHCP server gave it".into(),
    };
    Error::Unreachable(format!(
        "{m}. The NAS finishes by itself: look for it {place}; if the new setup did not work there, \
         it is back at the old address within {} minutes",
        script::TIMEOUT_SECS.div_ceil(60)
    ))
}
