//! What DSM's connection log says about attacks and about this computer's own address.
use super::address::{is_public, parse_source};
use super::state;
use crate::config::Incident;
use crate::dsm::Dsm;
use crate::error::Result;
use crate::model::logs::{self, Entry, SignIn};
use ipnet::IpNet;
use jiff::{SignedDuration, civil::DateTime};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

const LIMIT: u64 = 10_000;
const FORMAT: &str = "%Y-%m-%d %H:%M:%S";

/// Parts of the environment injection of CVE-2024-10441, as victims saw them in the sign-in log.
pub const INJECTION: [&str; 3] = ["PLUGIN_VALUE_END", "LD_PRELOAD=", "LD_DEBUG_OUTPUT"];
/// The server the malware was fetched from, as reported by victims in October 2026.
const KNOWN_BAD: [&str; 1] = ["46.8.78.122"];

pub struct Log {
    /// Newest first.
    pub entries: Vec<Entry>,
    /// Start of the period that is judged, in NAS local time.
    since: String,
    /// The entries reach back to `since`.
    pub covers_period: bool,
}

pub fn load(dsm: &dyn Dsm, hours: u32) -> Result<Log> {
    let now = state::nas_time(dsm)?;
    let since = now
        .checked_sub(SignedDuration::from_hours(hours.into()))
        .map_err(|e| crate::error::Error::Usage(format!("--hours: {e}")))?
        .strftime(FORMAT)
        .to_string();
    let entries = logs::connections(dsm, None, LIMIT)?;
    let covers_period = (entries.len() as u64) < LIMIT
        || entries
            .last()
            .is_some_and(|e| e.time.as_str() < since.as_str());
    Ok(Log {
        entries,
        since,
        covers_period,
    })
}

impl Log {
    fn period(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .take_while(|e| e.time.as_str() >= self.since.as_str())
    }
    pub fn recent(&self) -> impl Iterator<Item = (&Entry, &SignIn)> {
        self.period().filter_map(|e| Some((e, e.sign_in.as_ref()?)))
    }
    /// There are entries, but not one was understood as a sign-in: "none from outside" would
    /// then say nothing.
    pub fn unrecognised(&self) -> bool {
        self.recent().next().is_none()
            && (self.period().next().is_some() || self.entries.iter().all(|e| e.sign_in.is_none()))
    }
}

/// Entries (of any age) with traces of the known attack, and the trace that matched.
pub fn exploit_attempts<'a>(log: &'a Log, config: &Incident) -> Vec<(&'a Entry, String)> {
    let bad: Vec<IpNet> = KNOWN_BAD
        .iter()
        .copied()
        .chain(config.ioc_ips.iter().map(String::as_str))
        .filter_map(parse_source)
        .collect();
    let mut strings: Vec<&str> = INJECTION.to_vec();
    strings.extend(config.ioc_strings.iter().map(String::as_str));
    strings.retain(|s| !s.is_empty());
    log.entries
        .iter()
        .filter_map(|e| {
            if let Some(s) = strings.iter().find(|s| e.text.contains(**s)) {
                return Some((e, s.to_string()));
            }
            let mut addresses = e
                .text
                .split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
                .filter_map(|t| t.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical());
            addresses
                .find(|ip| bad.iter().any(|n| n.contains(ip)))
                .map(|ip| (e, ip.to_string()))
        })
        .collect()
}

/// `ops from 192.0.2.7 (3)`, most frequent first.
pub fn summary<'a>(sign_ins: impl Iterator<Item = &'a SignIn>, by_user: bool) -> Vec<String> {
    let mut count: BTreeMap<String, u64> = BTreeMap::new();
    for s in sign_ins {
        let key = if by_user {
            format!("{} from {}", s.user, s.from)
        } else {
            s.from.to_string()
        };
        *count.entry(key).or_default() += 1;
    }
    let mut rows: Vec<_> = count.into_iter().collect();
    rows.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    rows.into_iter()
        .map(|(k, n)| format!("{k} ({n})"))
        .collect()
}

/// Every IPv4 address this computer may have for the firewall: where `account` signed in from
/// last and within the 24 hours before that. The log cannot tell computers apart that use the
/// same account, so all of them have to be usable. `Err` says why an address cannot be trusted.
pub fn this_computer(
    log: &[Entry],
    account: &str,
    nas: &[IpAddr],
) -> Result<Vec<Ipv4Addr>, String> {
    if account.is_empty() {
        return Err("it is not known which account this session uses; sign in again".into());
    }
    let mut mine = log.iter().filter_map(|e| {
        let s = e.sign_in.as_ref()?;
        (s.ok && s.user.eq_ignore_ascii_case(account)).then_some((e.time.as_str(), s.from))
    });
    let Some((newest, first)) = mine.next() else {
        return Err(format!("the log shows no sign-in of {account:?}"));
    };
    let mut seen = vec![first];
    for (time, ip) in mine.take_while(|(t, _)| within_a_day(t, newest)) {
        if time <= newest && !seen.contains(&ip) {
            seen.push(ip);
        }
    }
    seen.into_iter()
        .map(|ip| match ip {
            IpAddr::V4(a) if a.is_loopback() || nas.contains(&ip) => Err(format!(
                "DSM logged {account:?} as {a}, an address of the NAS itself (a reverse proxy or \
                 a VPN on the NAS), so the real address is not known"
            )),
            IpAddr::V4(a) if is_public(ip) => Err(format!(
                "DSM logged {account:?} from the public address {a}"
            )),
            IpAddr::V4(a) => Ok(a),
            IpAddr::V6(a) => Err(format!(
                "DSM logged {account:?} from the IPv6 address {a}, which an IPv4 rule cannot let in"
            )),
        })
        .collect()
}

/// What `--force-firewall` can still use: the addresses that a rule can let in.
pub fn usable_anyway(log: &[Entry], account: &str) -> Vec<Ipv4Addr> {
    let newest = log.iter().find_map(|e| {
        let s = e.sign_in.as_ref()?;
        (s.ok && s.user.eq_ignore_ascii_case(account)).then_some(s.from)
    });
    match newest {
        Some(IpAddr::V4(a)) if !a.is_loopback() => vec![a],
        _ => vec![],
    }
}

fn within_a_day(time: &str, newest: &str) -> bool {
    let parse = |t: &str| DateTime::strptime(FORMAT, t);
    match (parse(time), parse(newest)) {
        (Ok(t), Ok(n)) => n.duration_since(t) <= SignedDuration::from_hours(24),
        // An unreadable time may be recent.
        _ => true,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn entry(time: &str, user: &str, from: &str, ok: bool) -> Entry {
        let what = if ok {
            "signed in to [DSM] successfully via [password]."
        } else {
            "failed to sign in to [DSM] via [password] due to authorization failure."
        };
        Entry {
            time: time.into(),
            text: format!("User [{user}] from [{from}] {what}"),
            sign_in: Some(SignIn {
                user: user.into(),
                from: from.parse().unwrap(),
                ok,
            }),
        }
    }

    fn mine(entries: &[Entry]) -> Result<Vec<Ipv4Addr>, String> {
        this_computer(entries, "ops", &["192.168.1.10".parse().unwrap()])
    }

    #[test]
    fn every_recent_address_of_the_account_has_to_be_usable() {
        let t = "2026-11-20 10:00:00";
        let day = "2026-11-19 11:00:00";
        let old = "2026-11-18 09:00:00";
        let at = |list: &[(&str, &str, &str, bool)]| {
            mine(
                &list
                    .iter()
                    .map(|(t, u, f, ok)| entry(t, u, f, *ok))
                    .collect::<Vec<_>>(),
            )
        };
        let ips = |r: Result<Vec<Ipv4Addr>, String>| {
            r.unwrap().iter().map(|a| a.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(
            ips(at(&[
                (t, "eve", "203.0.113.9", true),
                (t, "ops", "203.0.113.9", false),
                (t, "OPS", "192.168.1.5", true),
                (day, "ops", "192.168.1.7", true),
                (old, "ops", "203.0.113.9", true),
            ])),
            ["192.168.1.5", "192.168.1.7"]
        );
        for bad in ["127.0.0.1", "203.0.113.9", "fd00::5", "::1", "192.168.1.10"] {
            assert!(at(&[(t, "ops", bad, true)]).is_err(), "{bad}");
            let older = at(&[(t, "ops", "192.168.1.5", true), (day, "ops", bad, true)]);
            assert!(older.is_err(), "{bad}");
        }
        assert!(at(&[(t, "eve", "192.168.1.5", true)]).is_err());
        assert!(this_computer(&[entry(t, "", "192.168.1.5", true)], "", &[]).is_err());
    }

    #[test]
    fn finds_traces_of_the_attack() {
        let mut entries = vec![
            entry("2026-11-20 10:00:00", "ops", "192.168.1.5", true),
            entry("2026-11-20 09:00:00", "x", "46.8.78.122", false),
            entry("2026-11-20 08:00:00", "x", "198.51.100.77", false),
            entry(
                "2026-10-20 08:00:00",
                "x PLUGIN_VALUE_END",
                "198.51.100.1",
                false,
            ),
        ];
        entries[3].text.push_str(" LD_PRELOAD=/tmp/x");
        let log = Log {
            entries,
            since: "2026-11-19 10:00:00".into(),
            covers_period: true,
        };
        let config = Incident {
            ioc_ips: vec!["198.51.100.64/26".into()],
            ..Incident::default()
        };
        let got: Vec<_> = exploit_attempts(&log, &config)
            .into_iter()
            .map(|(_, w)| w)
            .collect();
        assert_eq!(got, ["46.8.78.122", "198.51.100.77", "PLUGIN_VALUE_END"]);
        assert_eq!(log.recent().count(), 3);
    }
}
