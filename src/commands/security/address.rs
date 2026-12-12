//! Address rules shared by the audit and the firewall change.
use crate::config::{Config, parse_network};
use ipnet::{IpNet, Ipv4Net};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Private, loopback, link-local and carrier-grade NAT ranges cannot be reached from the
/// internet; everything else counts as public.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || shared)
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_unspecified()
                || a.is_multicast())
        }
    }
}

/// Reads `192.0.2.1`, `192.0.2.0/24` and `192.0.2.0/255.255.255.0`.
pub fn parse_source(text: &str) -> Option<IpNet> {
    let t = text.trim();
    if let Some((ip, mask)) = t.split_once('/')
        && let (Ok(ip), Ok(mask)) = (ip.trim().parse::<Ipv4Addr>(), mask.trim().parse())
    {
        return Ipv4Net::with_netmask(ip, mask)
            .ok()
            .map(|n| IpNet::V4(n.trunc()));
    }
    parse_network(t).ok().map(|n| n.trunc())
}

/// The IPv4 networks the owner signs in from, safe to let through a firewall. `Err` says why one
/// of them is too wide: it is never dropped silently, because the owner may depend on it.
pub fn expected_ipv4(config: &Config) -> Result<Vec<Ipv4Net>, String> {
    // The IPv4 part of what `Nas::expects` means by "empty": loopback needs no firewall rule.
    const PRIVATE: [&str; 5] = [
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "100.64.0.0/10",
        "169.254.0.0/16",
    ];
    let configured = &config.nas.allowed_networks;
    if configured.is_empty() {
        return Ok(PRIVATE.iter().filter_map(|n| n.parse().ok()).collect());
    }
    let mut out = Vec::new();
    for entry in configured {
        let IpNet::V4(net) = parse_network(entry).map_err(|e| e.to_string())? else {
            continue;
        };
        let net = net.trunc();
        if net.prefix_len() < 8 {
            return Err(format!("nas.allowed_networks: {net} is wider than /8"));
        }
        // Both ends, so that a network that starts in a private range and leaves it counts.
        let public = is_public(net.network().into()) || is_public(net.broadcast().into());
        if public && net.prefix_len() < 24 {
            return Err(format!(
                "nas.allowed_networks: {net} is public and wider than /24"
            ));
        }
        if !net.network().is_loopback() && !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

/// Host and port of `https://192.0.2.10:5001`.
pub fn host_port(origin: &str) -> Option<(String, u16)> {
    let (scheme, rest) = origin.split_once("://")?;
    let authority = rest.split('/').next()?;
    let default = if scheme == "http" { 80 } else { 443 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, p.parse().ok()?),
        _ => (authority, default),
    };
    let host = host.trim_matches(['[', ']']).to_lowercase();
    (!host.is_empty()).then_some((host, port))
}

/// Whether a new TCP connection can be opened. Commands take it as a parameter, so that tests
/// never touch the network.
pub type Connect<'a> = &'a dyn Fn(&str, u16) -> bool;

pub fn connect(host: &str, port: u16) -> bool {
    let wait = Duration::from_secs(3);
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    addresses
        .collect::<Vec<SocketAddr>>()
        .iter()
        .any(|a| TcpStream::connect_timeout(a, wait).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(networks: &[&str]) -> Config {
        let mut c = Config::default();
        c.nas.allowed_networks = networks.iter().map(|s| s.to_string()).collect();
        c
    }

    #[test]
    fn sources_in_every_notation() {
        for s in ["192.0.2.0/24", "192.0.2.0/255.255.255.0", " 192.0.2.9/24"] {
            assert_eq!(parse_source(s).unwrap().to_string(), "192.0.2.0/24", "{s}");
        }
        assert_eq!(
            parse_source("192.0.2.7").unwrap().to_string(),
            "192.0.2.7/32"
        );
        assert_eq!(parse_source("192.0.2.0/255.0.255.0"), None);
        assert_eq!(parse_source("home"), None);
    }

    #[test]
    fn expected_networks_have_a_maximum_width() {
        assert_eq!(expected_ipv4(&config(&[])).unwrap().len(), 5);
        let ok = expected_ipv4(&config(&["10.0.0.0/8", "203.0.113.0/24", "fd00::/8"])).unwrap();
        assert_eq!(ok.len(), 2);
        for wide in ["0.0.0.0/0", "10.0.0.0/7", "203.0.112.0/23", "172.16.0.0/11"] {
            assert!(
                expected_ipv4(&config(&["10.0.0.0/8", wide])).is_err(),
                "{wide}"
            );
        }
    }

    #[test]
    fn origins() {
        let p = |s| host_port(s).unwrap();
        assert_eq!(p("https://192.0.2.10:5001"), ("192.0.2.10".into(), 5001));
        assert_eq!(p("https://nas.example/x"), ("nas.example".into(), 443));
        assert_eq!(
            p("https://[2001:db8::1]:5001"),
            ("2001:db8::1".into(), 5001)
        );
        assert_eq!(p("https://[2001:db8::1]"), ("2001:db8::1".into(), 443));
        assert_eq!(host_port("nas"), None);
    }
}
