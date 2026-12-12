//! DSM's firewall profile: who it lets in, and a version that lets only known addresses in.
//!
//! DSM goes through the rules of `global`, then those of the interface a packet arrives on, and
//! then applies the interface's policy. Everything here works on the JSON DSM returned, so that
//! fields this program does not know survive a change.
use super::address::parse_source;
use super::state::{flag, need_flag};
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, text};
use ipnet::{IpNet, Ipv4Net, Ipv4Subnets};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, Ipv4Addr};

pub const FIREWALL: &str = "SYNO.Core.Security.Firewall";
pub const PROFILE: &str = "SYNO.Core.Security.Firewall.Profile";
pub const APPLY: &str = "SYNO.Core.Security.Firewall.Profile.Apply";
const ADAPTER: &str = "SYNO.Core.Security.Firewall.Adapter";
const GLOBAL: &str = "global";
const NOT_UNDERSTOOD: &str = "has sources that are not understood";
const ODD_POLICY: &str = "has a policy that is not understood, so it may let anybody in";

#[derive(Debug, Clone, PartialEq)]
pub struct Firewall {
    pub enabled: bool,
    pub name: String,
    pub profile: Map<String, Value>,
    /// Interfaces the firewall can filter, or why they could not be listed.
    pub adapters: Result<Vec<String>, String>,
}

pub fn enabled(dsm: &dyn Dsm) -> Result<(bool, String)> {
    let call = Call::read(FIREWALL, "get").version(1);
    let v = dsm.call(&call)?;
    Ok((
        need_flag(&v, "enable_firewall", &call)?,
        text(&v, "profile_name"),
    ))
}

pub fn load_profile(dsm: &dyn Dsm, name: &str) -> Result<Map<String, Value>> {
    let call = Call::read(PROFILE, "get").version(1).arg("name", name);
    match dsm.call(&call)? {
        Value::Object(o) => Ok(o),
        _ => Err(Error::failed("DSM returned no firewall profile")),
    }
}

pub fn load(dsm: &dyn Dsm) -> Result<Firewall> {
    let (enabled, name) = enabled(dsm)?;
    if name.is_empty() {
        return Err(Error::failed("DSM names no firewall profile"));
    }
    let profile = load_profile(dsm, &name)?;
    let call = Call::read(ADAPTER, "list")
        .version(1)
        .arg("profile_name", name.as_str());
    let adapters = match dsm.call(&call) {
        Ok(v) => Some(adapter_names(&v))
            .filter(|a| !a.is_empty())
            .ok_or_else(|| "DSM listed no network interfaces".to_string()),
        Err(e) => Err(e.to_string()),
    };
    Ok(Firewall {
        enabled,
        name,
        profile,
        adapters,
    })
}

fn adapter_names(v: &Value) -> Vec<String> {
    let items = v
        .as_array()
        .or_else(|| v.as_object()?.values().find_map(Value::as_array));
    let mut names: Vec<String> = items
        .into_iter()
        .flatten()
        .map(|a| match a {
            Value::String(s) => s.clone(),
            o => ["ifname", "adapter", "id", "name"]
                .into_iter()
                .map(|k| text(o, k))
                .find(|s| !s.is_empty())
                .unwrap_or_default(),
        })
        .filter(|n| !n.is_empty() && n != GLOBAL)
        .collect();
    names.sort();
    names.dedup();
    names
}

#[derive(Debug, PartialEq)]
enum Source {
    Any,
    Networks(Vec<IpNet>),
    Unknown,
}

fn source(rule: &Value) -> Source {
    let group = text(rule, "source_ip_group");
    if group == "all" {
        return Source::Any;
    }
    if !matches!(group.as_str(), "ip" | "iprange" | "netmask") {
        return Source::Unknown;
    }
    let parts: Vec<&str> = match &rule["source_ip"] {
        Value::String(s) => s.split(',').collect(),
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        _ => return Source::Unknown,
    };
    let mut nets = Vec::new();
    for part in parts {
        if let Some(net) = parse_source(part) {
            nets.push(net);
        } else if let Some((from, to)) = part.split_once('-')
            && let (Ok(from), Ok(to)) = (from.trim().parse(), to.trim().parse::<Ipv4Addr>())
            && from <= to
        {
            nets.extend(Ipv4Subnets::new(from, to, 0).map(IpNet::V4));
        } else {
            return Source::Unknown;
        }
    }
    // A handful of huge blocks is the same as no restriction.
    if nets.iter().any(|n| n.prefix_len() < 8) {
        return Source::Any;
    }
    if nets.is_empty() {
        return Source::Unknown;
    }
    Source::Networks(nets)
}

fn on(rule: &Value) -> bool {
    flag(&rule["enable"]) != Some(false)
}

fn allows(rule: &Value) -> bool {
    on(rule) && text(rule, "policy") == "allow"
}

/// Every port and protocol.
fn all_ports(rule: &Value) -> bool {
    text(rule, "port_group") == "all"
        && matches!(text(rule, "protocol").as_str(), "all" | "" | "any")
}

/// Nothing gets past this rule.
fn blanket_drop(rule: &Value) -> bool {
    on(rule)
        && is_drop(&text(rule, "policy"))
        && all_ports(rule)
        && text(rule, "source_ip_group") == "all"
}

fn is_drop(policy: &str) -> bool {
    matches!(policy, "drop" | "deny")
}

fn is_interface(v: &Value) -> bool {
    v["rules"].is_array() || v["policy"].is_string()
}

/// The rules up to and including the first one that nothing gets past.
fn effective(scope: &Value) -> (&[Value], bool) {
    let rules = list(scope, "rules");
    match rules.iter().position(blanket_drop) {
        Some(i) => (&rules[..=i], true),
        None => (rules, is_drop(&text(scope, "policy"))),
    }
}

fn scopes(profile: &Map<String, Value>) -> impl Iterator<Item = (&String, &Value)> {
    profile.iter().filter(|(_, v)| is_interface(v))
}

/// Every way in for addresses that nobody listed, in words.
pub fn openings(profile: &Map<String, Value>, adapters: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(global) = profile.get(GLOBAL) {
        if open_rules(GLOBAL, global, &mut out) {
            return out;
        }
        match text(global, "policy").as_str() {
            "allow" => out.push("global: unmatched connections are allowed".into()),
            "" | "none" => {}
            // `open_rules` has returned for a drop.
            _ => out.push(format!("global: the profile {ODD_POLICY}")),
        }
    }
    let mut seen = Vec::new();
    for (name, v) in scopes(profile).filter(|(n, _)| *n != GLOBAL) {
        seen.push(name.clone());
        if !open_rules(name, v, &mut out) {
            out.push(format!("{name}: unmatched connections are allowed"));
        }
    }
    for a in adapters.iter().filter(|a| !seen.contains(a)) {
        out.push(format!("{a}: has no rules, so everything is allowed"));
    }
    if seen.is_empty() && adapters.is_empty() {
        out.push("the profile has no rules for any interface".into());
    }
    out
}

/// Adds the rules that let anybody in; returns whether everything unmatched is dropped.
fn open_rules(scope: &str, v: &Value, out: &mut Vec<String>) -> bool {
    let (rules, closed) = effective(v);
    for r in rules.iter().filter(|r| on(r)) {
        let policy = text(r, "policy");
        if is_drop(&policy) {
            continue;
        }
        let name = match text(r, "name") {
            n if n.is_empty() => format!("for ports {}", ports(r)),
            n => format!("{n:?} for ports {}", ports(r)),
        };
        if policy != "allow" {
            out.push(format!("{scope}: the rule {name} {ODD_POLICY}"));
            continue;
        }
        match source(r) {
            Source::Any => out.push(format!("{scope}: the rule {name} lets every address in")),
            Source::Unknown => out.push(format!("{scope}: the rule {name} {NOT_UNDERSTOOD}")),
            Source::Networks(_) => {}
        }
    }
    closed
}

fn ports(rule: &Value) -> String {
    match (text(rule, "port_group"), text(rule, "ports")) {
        (g, p) if p.is_empty() && g.is_empty() => "?".into(),
        (g, p) if p.is_empty() || g == "all" => g,
        (_, p) => p,
    }
}

/// Whether a new connection from `ip` to any port gets through on `interface`. Doubt counts as no.
pub fn admits(profile: &Map<String, Value>, interface: &str, ip: Ipv4Addr) -> bool {
    for scope in [GLOBAL, interface] {
        let Some(v) = profile.get(scope) else {
            continue;
        };
        for rule in list(v, "rules").iter().filter(|r| on(r)) {
            let hit = match source(rule) {
                Source::Any => Some(true),
                Source::Networks(n) => Some(n.iter().any(|n| n.contains(&IpAddr::V4(ip)))),
                Source::Unknown => None,
            };
            match (allows(rule), hit) {
                (true, Some(true)) if all_ports(rule) => return true,
                (false, Some(true) | None) => return false,
                _ => {}
            }
        }
        match text(v, "policy").as_str() {
            "allow" => return true,
            p if is_drop(p) => return false,
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hardened {
    pub profile: Map<String, Value>,
    pub interfaces: Vec<String>,
    /// What changes, one line each.
    pub changes: Vec<String>,
}

/// Lets `own` (this computer) and `networks` in and closes everything else. Rules with specific
/// sources stay and keep their place before the networks, so that an existing denial still wins;
/// only `own` comes first. Rules that let every address in are switched off, not deleted.
pub fn harden(fw: &Firewall, own: &[Ipv4Addr], networks: &[Ipv4Net]) -> Result<Hardened, String> {
    if own.is_empty() && networks.is_empty() {
        return Err("no address would be allowed in".into());
    }
    let mut interfaces = fw
        .adapters
        .clone()
        .map_err(|e| format!("cannot list the interfaces of the NAS: {e}"))?;
    interfaces.extend(
        scopes(&fw.profile)
            .map(|(n, _)| n.clone())
            .filter(|n| n != GLOBAL),
    );
    interfaces.sort();
    interfaces.dedup();
    let mut profile = fw.profile.clone();
    profile.entry("name").or_insert(json!(fw.name));
    let template = scopes(&fw.profile)
        .flat_map(|(_, v)| list(v, "rules"))
        .find(|r| all_ports(r))
        .cloned();
    let mut changes = Vec::new();
    if !fw.enabled {
        changes.push("switch the firewall on".to_string());
    }
    for scope in std::iter::once(GLOBAL).chain(interfaces.iter().map(String::as_str)) {
        let entry = profile
            .entry(scope)
            .or_insert_with(|| json!({"policy": "none", "rules": []}));
        if !is_interface(entry) {
            return Err(format!("DSM's profile has an unexpected entry {scope:?}"));
        }
        let policy = text(entry, "policy");
        let mut rules = list(entry, "rules").to_vec();
        for r in rules.iter_mut() {
            if allows(r) && source(r) == Source::Any {
                r["enable"] = json!(false);
                changes.push(format!(
                    "{scope}: switch off the rule that lets every address reach ports {}",
                    ports(r)
                ));
            }
        }
        let global = scope == GLOBAL;
        let closes = is_drop(&policy) || rules.iter().any(blanket_drop);
        if !global || closes {
            for n in networks {
                let rule = allow(template.as_ref(), IpNet::V4(*n));
                let end = rules.iter().position(blanket_drop).unwrap_or(rules.len());
                if !rules[..end].iter().any(|r| same(r, &rule)) {
                    rules.insert(end, rule);
                    changes.push(format!("{scope}: allow {n}"));
                }
            }
        }
        for ip in own.iter().rev() {
            let rule = allow(template.as_ref(), IpNet::V4(Ipv4Net::from(*ip)));
            let end = rules
                .iter()
                .position(|r| on(r) && !allows(r))
                .unwrap_or(rules.len());
            if !rules[..end].iter().any(|r| same(r, &rule)) {
                rules.insert(0, rule);
                changes.push(format!("{scope}: allow this computer, {ip}"));
            }
        }
        let want = match (global, policy.as_str()) {
            (false, _) => "drop",
            (true, "allow" | "") => "none",
            (true, p) => p,
        };
        if want != policy {
            changes.push(format!("{scope}: policy {policy} -> {want}"));
        }
        entry["policy"] = json!(want);
        entry["rules"] = Value::Array(rules);
    }
    let hardened = Hardened {
        profile,
        interfaces,
        changes,
    };
    hardened.check(&hardened.profile, &fw.profile, own, networks)?;
    Ok(hardened)
}

impl Hardened {
    /// Whether `stored` does what this change is for. Judged by meaning, because DSM may store
    /// the same rule in another notation.
    pub fn check(
        &self,
        stored: &Map<String, Value>,
        before: &Map<String, Value>,
        own: &[Ipv4Addr],
        networks: &[Ipv4Net],
    ) -> Result<(), String> {
        for i in &self.interfaces {
            if let Some(ip) = own.iter().find(|ip| !admits(stored, i, **ip)) {
                return Err(format!("{i} would shut this computer ({ip}) out"));
            }
            let has = |net: &Ipv4Net| {
                let rule = allow(None, IpNet::V4(*net));
                let scope = |s: &str| stored.get(s).map(effective).unwrap_or((&[], false));
                let (global, global_closes) = scope(GLOBAL);
                let here = if global_closes { &[] } else { scope(i).0 };
                global.iter().chain(here).any(|r| same(r, &rule))
            };
            if let Some(n) = networks.iter().find(|n| !has(n)) {
                return Err(format!("{i} would not let {n} in"));
            }
        }
        for (scope, v) in scopes(before) {
            let kept = stored.get(scope).map_or(&[][..], |v| list(v, "rules"));
            let lost = list(v, "rules")
                .iter()
                .filter(|r| on(r) && !(allows(r) && source(r) == Source::Any))
                .any(|r| !kept.iter().any(|k| alike(k, r)));
            if lost {
                return Err(format!("{scope} would lose an existing rule"));
            }
        }
        let open = openings(stored, &self.interfaces);
        match open.iter().find(|o| !o.ends_with(NOT_UNDERSTOOD)) {
            Some(o) => Err(format!("it would still be open: {o}")),
            None => Ok(()),
        }
    }
}

/// Same sources, ports and policy; the notation and unknown fields may differ.
fn alike(a: &Value, b: &Value) -> bool {
    let key = |r: &Value| {
        (
            on(r),
            text(r, "policy"),
            text(r, "port_group"),
            text(r, "ports"),
            text(r, "protocol"),
        )
    };
    key(a) == key(b)
        && match (source(a), source(b)) {
            (Source::Unknown, Source::Unknown) => a["source_ip"] == b["source_ip"],
            (a, b) => a == b,
        }
}

fn same(a: &Value, b: &Value) -> bool {
    allows(a) && allows(b) && all_ports(a) && all_ports(b) && source(a) == source(b)
}

/// The way DSM spells "all ports" is taken from a rule the owner made, if there is one.
fn allow(template: Option<&Value>, net: IpNet) -> Value {
    let field = |key: &str, default: &str| {
        template
            .map(|t| t[key].clone())
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| json!(default))
    };
    let single = net.prefix_len() == net.max_prefix_len();
    json!({
        "enable": true,
        "log": false,
        "name": "nasctl",
        "policy": "allow",
        "port_direction": field("port_direction", ""),
        "port_group": "all",
        "ports": field("ports", ""),
        "protocol": field("protocol", "all"),
        "source_ip": if single {
            net.addr().to_string()
        } else {
            format!("{}/{}", net.network(), net.netmask())
        },
        "source_ip_group": if single { "ip" } else { "netmask" },
    })
}

#[cfg(test)]
mod tests;
