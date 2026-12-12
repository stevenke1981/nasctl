//! `nasctl logs`: failed sign-ins by account and by address, and successful ones from outside
//! the networks the NAS is expected to be used from.
use super::finding::{Level, verdict};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::logs::{self, Entry};
use crate::model::system::SystemInfo;
use crate::outcome::{Outcome, table};
use jiff::Span;
use jiff::civil::{Date, DateTime};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Start of the period: `24h`, `7d`, `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS` (NAS time)
    #[arg(long, default_value = "24h")]
    pub since: String,
    /// Read at most this many log entries, newest first
    #[arg(long, default_value_t = 5000)]
    pub limit: u64,
    /// Show this many accounts and addresses
    #[arg(long, default_value_t = 10)]
    pub top: usize,
}

const FORMAT: &str = "%Y-%m-%d %H:%M:%S";

fn civil(text: &str) -> Option<DateTime> {
    let t = text.trim().replace('/', "-");
    t.parse::<DateTime>()
        .ok()
        .or_else(|| t.parse::<Date>().ok().map(|d| d.at(0, 0, 0, 0)))
}

/// The first log time to include, as text that sorts like the log's own times.
fn resolve_since(ctx: &Ctx, since: &str) -> Result<String> {
    let s = since.trim();
    if let Some(at) = civil(s) {
        return Ok(at.strftime(FORMAT).to_string());
    }
    let (digits, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = digits.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
        Error::Usage(format!(
            "--since {since:?} is not 24h, 7d, YYYY-MM-DD or YYYY-MM-DD HH:MM:SS"
        ))
    })?;
    let span = match unit {
        "m" => Span::new().minutes(n),
        "h" => Span::new().hours(n),
        "d" => Span::new().days(n),
        _ => {
            return Err(Error::Usage(format!(
                "--since {since:?}: the unit must be m, h or d"
            )));
        }
    };
    // Relative periods count from the NAS clock, which is the one the log uses.
    let info = SystemInfo::load(ctx.dsm.as_ref())?;
    let now = civil(&info.time).ok_or_else(|| {
        Error::failed("cannot read the NAS clock; give --since as a date such as 2026-12-01")
    })?;
    let start = now
        .checked_sub(span)
        .map_err(|e| Error::Usage(format!("--since {since:?}: {e}")))?;
    Ok(start.strftime(FORMAT).to_string())
}

#[derive(Default)]
struct Tally {
    count: u64,
    others: BTreeSet<String>,
}

fn top<K: Ord + Clone>(map: BTreeMap<K, Tally>, n: usize) -> Vec<(K, Tally)> {
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let since = resolve_since(ctx, &args.since)?;
    let entries = logs::connections(ctx.dsm.as_ref(), Some(&since), args.limit)?;
    analyze(ctx, &entries, &since, args)
}

fn analyze(ctx: &Ctx, entries: &[Entry], since: &str, args: &Args) -> Result<Outcome> {
    let mut by_account: BTreeMap<String, Tally> = BTreeMap::new();
    let mut by_address: BTreeMap<IpAddr, Tally> = BTreeMap::new();
    let mut outside: BTreeMap<(String, IpAddr), (u64, String)> = BTreeMap::new();
    let (mut failed, mut ok, mut other) = (0u64, 0u64, 0u64);
    for e in entries {
        let Some(s) = &e.sign_in else {
            other += 1;
            continue;
        };
        if s.ok {
            ok += 1;
            if !ctx.config.nas.expects(s.from)? {
                // Entries are newest first, so the first one seen is the latest.
                let slot = outside
                    .entry((s.user.clone(), s.from))
                    .or_insert((0, e.time.clone()));
                slot.0 += 1;
            }
        } else {
            failed += 1;
            let a = by_account.entry(s.user.clone()).or_default();
            a.count += 1;
            a.others.insert(s.from.to_string());
            let b = by_address.entry(s.from).or_default();
            b.count += 1;
            b.others.insert(s.user.clone());
        }
    }
    let reached_limit = entries.len() as u64 >= args.limit;
    let recognized = ok + failed;
    let level = if !outside.is_empty() {
        Level::Warning
    } else if !entries.is_empty() && recognized == 0 {
        Level::Unreadable
    } else {
        Level::Note
    };

    let accounts = top(by_account, args.top);
    let addresses = top(by_address, args.top);
    let mut text = format!(
        "Sign-in log since {since} (NAS time): {} entries read, {failed} failed and {ok} successful sign-ins, {other} other lines.\n",
        entries.len()
    );
    if reached_limit {
        text += &format!(
            "The limit of {} entries was reached: older entries in this period were NOT examined. Raise --limit to look further back.\n",
            args.limit
        );
    }
    if entries.is_empty() {
        text += "The log has no entries in this period. The log may be switched off or empty; that is not evidence that nobody signed in.\n";
    } else if recognized == 0 {
        text += "None of the entries was recognized as a sign-in (the log may be in a language nasctl does not read). Nothing is known about sign-ins.\n";
    }
    text.push('\n');
    if outside.is_empty() {
        text += "Successful sign-ins from outside the expected networks: none found";
        text += if reached_limit {
            " in the entries read.\n"
        } else {
            ".\n"
        };
    } else {
        text += "Successful sign-ins from outside the expected networks:\n";
        let mut rows = vec![
            ["ACCOUNT", "ADDRESS", "TIMES", "LATEST"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(outside.iter().map(|((u, ip), (n, last))| {
            vec![u.clone(), ip.to_string(), n.to_string(), last.clone()]
        }));
        text += &table(&rows);
    }
    let failure_table = |title: &str, head: [&str; 3], rows: Vec<Vec<String>>| {
        if rows.is_empty() {
            return String::new();
        }
        let mut all = vec![head.map(String::from).to_vec()];
        all.extend(rows);
        format!("\n{title}\n{}", table(&all))
    };
    text += &failure_table(
        "Failed sign-ins by account:",
        ["ACCOUNT", "FAILED", "FROM ADDRESSES"],
        accounts
            .iter()
            .map(|(k, t)| vec![k.clone(), t.count.to_string(), t.others.len().to_string()])
            .collect(),
    );
    text += &failure_table(
        "Failed sign-ins by address:",
        ["ADDRESS", "FAILED", "ACCOUNTS TRIED"],
        addresses
            .iter()
            .map(|(k, t)| {
                vec![
                    k.to_string(),
                    t.count.to_string(),
                    t.others.len().to_string(),
                ]
            })
            .collect(),
    );
    let text = if level.needs_attention() {
        format!("{}\n\n{text}", verdict(level))
    } else {
        text
    };
    Ok(Outcome::new(
        json!({
            "since": since, "entries": entries.len(), "limit_reached": reached_limit,
            "failed": failed, "succeeded": ok, "other_lines": other, "level": level,
            "outside_successes": outside.iter().map(|((u, ip), (n, last))|
                json!({"account": u, "address": ip, "times": n, "latest": last})).collect::<Vec<_>>(),
            "failed_by_account": accounts.iter().map(|(k, t)|
                json!({"account": k, "failed": t.count, "addresses": t.others})).collect::<Vec<_>>(),
            "failed_by_address": addresses.iter().map(|(k, t)|
                json!({"address": k, "failed": t.count, "accounts": t.others})).collect::<Vec<_>>(),
        }),
        text,
    )
    .with_exit(level.exit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::{Value, json};

    fn line(time: &str, user: &str, ip: &str, ok: bool) -> Value {
        let descr = if ok {
            format!("User [{user}] from [{ip}] signed in to [DSM] successfully via [password].")
        } else {
            format!(
                "User [{user}] from [{ip}] failed to sign in to [DSM] via [password] due to authorization failure."
            )
        };
        json!({"time": time, "descr": descr})
    }

    fn dsm(items: Vec<Value>) -> FakeDsm {
        let total = items.len();
        FakeDsm::new()
            .on(
                "SYNO.Core.System",
                "info",
                json!({"time": "2026-12-13 12:00:00"}),
            )
            .on(
                "SYNO.Core.SyslogClient.Log",
                "list",
                json!({"items": items, "total": total}),
            )
    }

    fn args(since: &str) -> Args {
        Args {
            since: since.into(),
            limit: 5000,
            top: 10,
        }
    }

    #[test]
    fn counts_failures_and_finds_sign_ins_from_outside() {
        let d = dsm(vec![
            line("2026/12/13 11:00:00", "admin", "203.0.113.9", true),
            line("2026/12/13 10:00:00", "admin", "203.0.113.9", true),
            line("2026/12/13 09:00:00", "root", "198.51.100.4", false),
            line("2026/12/13 08:00:00", "admin", "198.51.100.4", false),
            line("2026/12/13 07:00:00", "ops", "192.168.1.5", true),
            json!({"time": "2026/12/13 06:00:00", "descr": "System started"}),
        ]);
        let o = run(&d.ctx(), &args("24h")).unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["since"], "2026-12-12 12:00:00");
        assert_eq!(o.data["failed"], 2);
        assert_eq!(o.data["outside_successes"][0]["times"], 2);
        assert_eq!(
            o.data["outside_successes"][0]["latest"],
            "2026-12-13 11:00:00"
        );
        assert_eq!(
            o.data["failed_by_address"][0]["accounts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(o.text.contains("203.0.113.9"));
        assert!(d.writes().is_empty());
    }

    #[test]
    fn a_quiet_log_says_how_far_it_looked() {
        let d = dsm(vec![line(
            "2026/12/13 07:00:00",
            "ops",
            "192.168.1.5",
            true,
        )]);
        let o = run(
            &d.ctx(),
            &Args {
                limit: 1,
                ..args("2026-12-01")
            },
        )
        .unwrap();
        assert_eq!(o.exit, 0);
        assert!(o.text.contains("NOT examined"), "{}", o.text);
        assert!(o.text.contains("none found in the entries read"));
        assert_eq!(o.data["since"], "2026-12-01 00:00:00");
    }

    #[test]
    fn an_empty_or_unreadable_log_is_not_reported_as_quiet() {
        let o = run(&dsm(vec![]).ctx(), &args("7d")).unwrap();
        assert!(o.text.contains("not evidence"), "{}", o.text);
        let d = dsm(vec![
            json!({"time": "2026/12/13 07:00:00", "descr": "Benutzer [x] hat sich angemeldet"}),
        ]);
        let o = run(&d.ctx(), &args("7d")).unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["level"], "unreadable");
    }

    #[test]
    fn bad_periods_are_usage_errors() {
        let d = dsm(vec![]);
        for bad in ["", "x", "0h", "5w", "-3d"] {
            let e = run(&d.ctx(), &args(bad)).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{bad:?}: {e}");
        }
    }

    #[test]
    fn account_names_in_text_cannot_move_the_cursor() {
        let d = dsm(vec![line(
            "2026/12/13 09:00:00",
            "ev\u{1b}[2Jil",
            "198.51.100.4",
            false,
        )]);
        let o = run(&d.ctx(), &args("24h")).unwrap();
        assert!(!o.text.contains('\u{1b}'));
    }
}
