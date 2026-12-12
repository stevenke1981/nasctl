//! DSM's connection log: who signed in from where.
use super::{list, number, text};
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    /// NAS local time, `YYYY-MM-DD HH:MM:SS`. Sorts as text.
    pub time: String,
    /// Partly chosen by whoever tries to sign in: escape it before showing it.
    pub text: String,
    pub sign_in: Option<SignIn>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SignIn {
    pub user: String,
    pub from: IpAddr,
    pub ok: bool,
}

const PAGE: u64 = 1000;

/// Entries not older than `since` (same format as `time`), newest first, at most `limit`.
pub fn connections(dsm: &dyn Dsm, since: Option<&str>, limit: u64) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < limit {
        let v = dsm.call(
            &Call::read("SYNO.Core.SyslogClient.Log", "list")
                .version(1)
                .arg("logtype", "connection")
                .arg("target", "LOCAL")
                .arg("dir", "desc")
                .arg("start", start)
                .arg("limit", PAGE.min(limit - start)),
        )?;
        let items = list(&v, "items");
        for item in items {
            let time = text(item, "time").replace('/', "-");
            if since.is_some_and(|s| time.as_str() < s) {
                return Ok(out);
            }
            let text = text(item, "descr");
            out.push(Entry {
                time,
                sign_in: sign_in(&text),
                text,
            });
        }
        start += items.len() as u64;
        if items.is_empty() || number(&v, "total").is_some_and(|n| start >= n) {
            break;
        }
    }
    Ok(out)
}

/// Reads `User [x] from [ip] signed in to [DSM] successfully via [password].` and
/// `User [x] from [ip] failed to sign in to [DSM] via [password] ...`.
///
/// The account name is free text and can imitate the rest of the line, so the line is read from
/// its end: the last `] from [ADDRESS]` is the one DSM wrote.
fn sign_in(line: &str) -> Option<SignIn> {
    const FROM: &str = "] from [";
    let rest = line.strip_prefix("User [")?;
    let (user, from, tail) = rest.rmatch_indices(FROM).find_map(|(at, _)| {
        let (ip, tail) = rest[at + FROM.len()..].split_once(']')?;
        Some((&rest[..at], ip.parse::<IpAddr>().ok()?, tail))
    })?;
    let ok = tail.contains("signed in to") && tail.contains("successfully");
    (ok || tail.contains("failed to")).then(|| SignIn {
        user: user.to_string(),
        from: from.to_canonical(),
        ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    #[test]
    fn an_account_name_cannot_forge_the_address() {
        let line = "User [ops] from [192.0.2.7] signed in to [DSM] successfully via [password].";
        let s = sign_in(line).unwrap();
        assert_eq!(s.user, "ops");
        assert_eq!(s.from.to_string(), "192.0.2.7");
        assert!(s.ok);
        let s = sign_in(
            "User [x] from [192.0.2.7] signed in to [DSM] successfully] from [203.0.113.9] \
             failed to sign in to [DSM] via [password]",
        )
        .unwrap();
        assert_eq!(s.from.to_string(), "203.0.113.9");
        assert!(!s.ok);
        assert_eq!(sign_in("System started"), None);
    }

    #[test]
    fn pages_until_the_start_time() {
        let dsm = FakeDsm::new().handle(|c| {
            let start = c.params["start"].as_u64().unwrap();
            let n = c.params["limit"].as_u64().unwrap();
            let items: Vec<_> = (start..start + n)
                .map(|i| json!({"time": format!("2026/10/{:02} 00:00:00", 30 - i / 500), "descr": "x"}))
                .collect();
            Some(Ok(json!({"items": items, "total": 100_000})))
        });
        let got = connections(&dsm, Some("2026-10-28 00:00:00"), 5000).unwrap();
        assert_eq!(got.len(), 1500);
        assert_eq!(dsm.calls().len(), 2);
        assert_eq!(connections(&dsm, None, 1200).unwrap().len(), 1200);
    }
}
