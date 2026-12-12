//! What is to change, checked before anybody is asked.
use crate::error::{Error, Result};
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Static {
        net: Ipv4Net,
        gateway: Ipv4Addr,
        dns: Ipv4Addr,
    },
    Dhcp,
}

fn usage<T>(message: String) -> Result<T> {
    Err(Error::Usage(message))
}

fn is_host(a: Ipv4Addr) -> bool {
    let first = a.octets()[0];
    (1..=223).contains(&first) && first != 127 && !a.is_link_local()
}

impl Change {
    pub fn fixed(net: Ipv4Net, gateway: Ipv4Addr, dns: Ipv4Addr) -> Result<Self> {
        let ip = net.addr();
        if !(1..=30).contains(&net.prefix_len()) {
            return usage(format!("/{} is not a usable subnet", net.prefix_len()));
        }
        for (what, a) in [("address", ip), ("gateway", gateway), ("DNS server", dns)] {
            if !is_host(a) {
                return usage(format!("{a} cannot be the {what}"));
            }
        }
        for (what, a) in [("address", ip), ("gateway", gateway)] {
            if a == net.network() || a == net.broadcast() {
                return usage(format!(
                    "{a} is the network or broadcast address of {}, not a possible {what}",
                    net.trunc()
                ));
            }
        }
        if !net.contains(&gateway) {
            return usage(format!("the gateway {gateway} is not in {}", net.trunc()));
        }
        if gateway == ip {
            return usage("the NAS cannot be its own gateway".into());
        }
        Ok(Change::Static { net, gateway, dns })
    }
}

/// Interfaces whose settings DSM keeps in an `ifcfg` file. The name becomes part of a path.
pub fn check_name(iface: &str) -> Result<()> {
    let plain = iface.len() <= 15
        && !iface.contains("..")
        && iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'));
    let known = ["eth", "bond", "ovs_eth", "ovs_bond"]
        .iter()
        .any(|p| iface.starts_with(p));
    if plain && known {
        Ok(())
    } else {
        usage(format!(
            "{iface:?} is not a LAN interface such as eth0, bond0 or ovs_eth0"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_that_cannot_work_are_refused() {
        let fixed = |net: &str, gateway: &str, dns: &str| {
            Change::fixed(
                net.parse().unwrap(),
                gateway.parse().unwrap(),
                dns.parse().unwrap(),
            )
        };
        assert!(fixed("192.0.2.10/24", "192.0.2.1", "198.51.100.1").is_ok());
        for (net, gateway, dns) in [
            ("192.0.2.0/24", "192.0.2.1", "192.0.2.1"),
            ("192.0.2.255/24", "192.0.2.1", "192.0.2.1"),
            ("192.0.2.10/24", "192.0.2.0", "192.0.2.1"),
            ("192.0.2.10/24", "192.0.2.255", "192.0.2.1"),
            ("192.0.2.10/24", "192.0.3.1", "192.0.2.1"),
            ("192.0.2.10/24", "192.0.2.10", "192.0.2.1"),
            ("192.0.2.10/24", "192.0.2.1", "0.0.0.0"),
            ("192.0.2.10/32", "192.0.2.10", "192.0.2.1"),
            ("192.0.2.10/31", "192.0.2.11", "192.0.2.1"),
            ("192.0.2.10/0", "192.0.2.1", "192.0.2.1"),
            ("127.0.0.5/8", "127.0.0.1", "192.0.2.1"),
            ("224.0.0.5/8", "224.0.0.1", "192.0.2.1"),
            ("169.254.0.5/16", "169.254.0.1", "192.0.2.1"),
        ] {
            let e = fixed(net, gateway, dns).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{net} {gateway} {dns}");
        }
    }

    #[test]
    fn interface_names() {
        for ok in ["eth0", "ovs_eth1", "bond0", "eth0.100"] {
            assert!(check_name(ok).is_ok());
        }
        for bad in ["", "lo", "eth0/../x", "eth0;id", "eth..", "pppoe", "eth 0"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
