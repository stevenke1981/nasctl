//! Items about ways in from the internet and who used them.
use super::{Item, Options};
use crate::commands::security::address::{Connect, host_port, is_public};
use crate::commands::security::signins::{self, Log};
use crate::commands::security::{firewall, state};
use crate::config::Config;
use crate::context::Ctx;
use crate::dsm::Dsm;
use crate::error::Result;
use crate::model::text;
use std::net::IpAddr;

pub fn firewall(dsm: &dyn Dsm, own: &Result<Vec<IpAddr>, String>) -> Item {
    const ID: &str = "firewall";
    const DO: &str = "let only your own networks in (`nasctl incident fix --only firewall`)";
    let on = match firewall::enabled(dsm) {
        Ok((on, _)) => on,
        Err(e) => return Item::skip(ID, e),
    };
    if !on {
        return match own {
            Err(e) => Item::warn(
                ID,
                format!("off; whether the NAS has a public address could not be checked: {e}"),
                DO,
            ),
            Ok(ips) => match ips.iter().find(|ip| is_public(**ip)) {
                Some(ip) => Item::fail(
                    ID,
                    format!("off, and the NAS itself has the public address {ip}"),
                    DO,
                ),
                None => Item::warn(ID, "off; only the router protects the NAS", DO),
            },
        };
    }
    let fw = match firewall::load(dsm) {
        Ok(f) => f,
        Err(e) => return Item::skip(ID, format!("on, but its rules cannot be read: {e}")),
    };
    let open = firewall::openings(&fw.profile, fw.adapters.as_deref().unwrap_or(&[]));
    if !open.is_empty() {
        return Item::warn(ID, format!("on, but {}", open.join("; ")), DO);
    }
    match fw.adapters {
        Ok(_) => Item::pass(ID, "on, and only listed addresses are let in"),
        Err(e) => Item::skip(
            ID,
            format!("on, but whether every interface has rules cannot be checked: {e}"),
        ),
    }
}

pub fn remote_access(dsm: &dyn Dsm) -> Vec<Item> {
    let switch = |id: &str, on: Result<bool>, what: &str, action: &str| match on {
        Ok(true) => Item::fail(id, format!("{what} is on"), action),
        Ok(false) => Item::pass(id, format!("{what} is off")),
        Err(e) => Item::skip(id, e),
    };
    let mut items = vec![
        switch(
            "quickconnect",
            state::quickconnect(dsm),
            "QuickConnect",
            "turn it off and use a VPN (`nasctl incident fix --only quickconnect`)",
        ),
        switch(
            "quickconnect-upnp",
            state::upnp(dsm),
            "automatic port forwarding for QuickConnect",
            "turn it off (`nasctl incident fix --only quickconnect`)",
        ),
    ];
    const ID: &str = "router-rules";
    items.push(match state::router_rules(dsm) {
        Ok(rules) => {
            let on: Vec<String> = rules
                .iter()
                .filter(|r| state::router_rule_on(r))
                .map(|r| {
                    let port = ["router_port", "wan_port", "ext_port"]
                        .into_iter()
                        .map(|k| text(r, k))
                        .find(|p| !p.is_empty());
                    port.unwrap_or_else(|| "?".into())
                })
                .collect();
            if on.is_empty() {
                Item::pass(ID, "DSM opens no port on the router")
            } else {
                Item::fail(
                    ID,
                    format!("DSM opens these ports on the router: {}", on.join(", ")),
                    "disable the rules (`nasctl incident fix --only router`); also look at the \
                     rules in the router itself",
                )
            }
        }
        Err(e) => Item::skip(ID, format!("{e}. {}", state::MAYBE_NO_ROUTER)),
    });
    items
}

pub fn log(log: Result<Log>, config: &Config, options: &Options) -> Vec<Item> {
    const EXTERNAL: &str = "external-sign-ins";
    const FAILED: &str = "failed-sign-ins";
    const EXPLOIT: &str = "exploit-attempts";
    let skip = |why: String| {
        [EXTERNAL, FAILED, EXPLOIT]
            .map(|id| Item::skip(id, &why))
            .to_vec()
    };
    let log = match log {
        Ok(l) => l,
        Err(e) => return skip(e.to_string()),
    };
    if log.entries.is_empty() {
        return skip("the connection log is empty: logging is off, or somebody cleared it".into());
    }
    let hours = options.hours;
    let unrecognised = log.unrecognised().then(|| {
        "no entry of the connection log was recognised as a sign-in; it may be in a language \
         nasctl does not read"
            .to_string()
    });
    let partial = format!(
        "the log of the last {hours} hours is too long to read completely; use a smaller --hours"
    );
    let outside: Vec<_> = log
        .recent()
        .map(|(_, s)| s)
        // `run` has checked the configuration; anything doubtful counts as unexpected.
        .filter(|s| s.ok && !config.nas.expects(s.from).unwrap_or(false))
        .collect();
    let external = if !outside.is_empty() {
        let who = signins::summary(outside.into_iter(), true);
        Item::fail(
            EXTERNAL,
            format!(
                "signed in from outside in the last {hours} hours: {}",
                who.join(", ")
            ),
            "if that was not you, change the password, sign out all sessions and run the audit \
             with --deep; otherwise add the network to nas.allowed_networks",
        )
    } else if let Some(why) = &unrecognised {
        Item::skip(EXTERNAL, why)
    } else if log.covers_period {
        Item::pass(
            EXTERNAL,
            format!("no successful sign-in from outside in the last {hours} hours"),
        )
    } else {
        Item::skip(EXTERNAL, &partial)
    };
    let failed: Vec<_> = log.recent().map(|(_, s)| s).filter(|s| !s.ok).collect();
    let n = failed.len() as u64;
    let failures = if n > options.failed_threshold {
        let mut from = signins::summary(failed.into_iter(), false);
        from.truncate(5);
        Item::warn(
            FAILED,
            format!(
                "{n} in the last {hours} hours, most from {}",
                from.join(", ")
            ),
            "take the sign-in page off the internet and keep auto block on",
        )
    } else if let Some(why) = &unrecognised {
        Item::skip(FAILED, why)
    } else if log.covers_period {
        Item::pass(FAILED, format!("{n} in the last {hours} hours"))
    } else {
        Item::skip(FAILED, &partial)
    };
    let attempts = signins::exploit_attempts(&log, &config.incident);
    let exploit = match attempts.first() {
        Some((e, what)) => Item::warn(
            EXPLOIT,
            format!(
                "{} log entries look like the attack ({what}), the newest from {}: {}",
                attempts.len(),
                e.time,
                e.text
            ),
            if options.deep {
                "see the deep-* items below for whether one worked"
            } else {
                "run the audit with --deep to see whether one worked"
            },
        ),
        None => Item::pass(
            EXPLOIT,
            format!(
                "no traces in the sign-in log, which goes back to {}",
                log.entries.last().map_or("?", |e| e.time.as_str())
            ),
        ),
    };
    vec![external, failures, exploit]
}

/// DSM's own ports and the file services.
const PORTS: [(u16, &str); 11] = [
    (5000, "DSM"),
    (5001, "DSM"),
    (21, "FTP"),
    (22, "SSH/SFTP"),
    (139, "SMB"),
    (445, "SMB"),
    (548, "AFP"),
    (873, "rsync"),
    (2049, "NFS"),
    (5005, "WebDAV"),
    (5006, "WebDAV"),
];

pub fn probe(ctx: &Ctx, own: &Result<Vec<IpAddr>, String>, connect: Connect) -> Vec<Item> {
    const ID: &str = "public-ports";
    let configured = ctx.config.nas.public_ip.trim();
    let mut targets: Vec<String> = own
        .iter()
        .flatten()
        .filter(|ip| is_public(**ip))
        .map(|ip| ip.to_string())
        .collect();
    if !configured.is_empty() && !targets.iter().any(|t| t == configured) {
        targets.push(configured.to_string());
    }
    if targets.is_empty() {
        return vec![match own {
            Ok(_) => Item::skip(
                ID,
                "the NAS has no public address of its own; set nas.public_ip to the router's",
            ),
            Err(e) => Item::skip(ID, e),
        }];
    }
    let origin = ctx.dsm.session().ok().and_then(|s| host_port(&s.origin));
    let mut ports = PORTS.to_vec();
    if let Some((_, p)) = &origin
        && !ports.iter().any(|(n, _)| n == p)
    {
        ports.push((*p, "DSM"));
    }
    // From inside the network a router often does not answer on its public address at all.
    let inside = origin
        .and_then(|(h, _)| h.parse::<IpAddr>().ok())
        .is_some_and(|ip| !is_public(ip));
    targets
        .into_iter()
        .map(|target| {
            let open: Vec<String> = ports
                .iter()
                .filter(|(p, _)| connect(&target, *p))
                .map(|(p, n)| format!("{p} ({n})"))
                .collect();
            if !open.is_empty() {
                Item::fail(
                    ID,
                    format!("{target} answers on {}", open.join(", ")),
                    "close these ports on the router and in the firewall; use a VPN instead",
                )
            } else if inside {
                Item::skip(
                    ID,
                    format!(
                        "{target} does not answer, but this computer is in the same network; \
                         test from outside, e.g. over a phone's connection"
                    ),
                )
            } else {
                Item::pass(
                    ID,
                    format!("{target} does not answer on DSM and file ports"),
                )
            }
        })
        .collect()
}
