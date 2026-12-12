//! The sign-in log: failed sign-ins in a window (a condition) and successful ones from outside
//! the expected networks since the last run (events).
use super::clock::format_nas_time;
use super::finding::{Finding, Level};
use crate::config::Config;
use crate::dsm::Dsm;
use crate::model::logs;

const GROUP: &str = "logs";
/// Entries read at most. A busy NAS under a password attack writes thousands a minute.
const LIMIT: u64 = 20_000;

/// From when successful sign-ins are looked at.
pub enum Since {
    /// First run: only the baseline is written.
    Never,
    /// The last run cannot be placed on the NAS clock.
    Unknown(String),
    At(String),
}

pub struct Input<'a> {
    pub dsm: &'a dyn Dsm,
    pub config: &'a Config,
    pub window_minutes: u64,
    pub threshold: u64,
    /// NAS time now, in NAS seconds.
    pub nas_now: Option<i64>,
    pub since: Since,
    /// Keys of sign-ins that were reported already.
    pub seen: &'a [String],
}

pub struct Scan {
    pub findings: Vec<Finding>,
    /// The log was read back to the start of both periods. Only then may the baseline move on.
    pub covered: bool,
    /// Keys to remember so that the next run does not report them again.
    pub seen: Vec<String>,
}

pub fn scan(i: &Input) -> Scan {
    let mut out = Scan {
        findings: Vec::new(),
        covered: true,
        seen: Vec::new(),
    };
    let unread =
        |why: &str| Finding::unreadable(GROUP, "signin_log", "sign-in log", "the sign-in log", why);

    let window_start = i.nas_now.map(|n| {
        format_nas_time(
            n - i64::try_from(i.window_minutes)
                .unwrap_or(0)
                .saturating_mul(60),
        )
    });
    if window_start.is_none() {
        out.covered = false;
        out.findings.push(unread(
            "the NAS clock is unknown, so the failed sign-ins of the window cannot be counted",
        ));
    }
    let event_since = match &i.since {
        Since::Never => None,
        Since::At(t) => Some(t.clone()),
        Since::Unknown(why) => {
            out.covered = false;
            out.findings.push(Finding::unreadable(
                GROUP,
                "signin_events",
                "sign-in log",
                "the sign-ins since the last run",
                why,
            ));
            None
        }
    };
    let fetch_since = [window_start.clone(), event_since.clone()]
        .into_iter()
        .flatten()
        .min();
    let Some(fetch_since) = fetch_since else {
        return out;
    };
    let entries = match logs::connections(i.dsm, Some(&fetch_since), LIMIT) {
        Ok(e) => e,
        Err(e) => {
            out.covered = false;
            out.findings.push(unread(&e.to_string()));
            return out;
        }
    };
    // Entries that are all something else: another wording or language. Nothing can be
    // said about the sign-ins, and the baseline must not move over them.
    if !entries.is_empty() && entries.iter().all(|e| e.sign_in.is_none()) {
        out.covered = false;
        out.findings.push(unread(&format!(
            "the log has {} entries and none reads as a sign-in (another wording or language?)",
            entries.len()
        )));
        return out;
    }
    // `connections` stops at `LIMIT` without saying so. If the entries reach back to the start
    // of the period, older ones may be missing: say so once, then go on from here.
    let reaches_back = event_since
        .as_ref()
        .zip(entries.last())
        .is_some_and(|(since, oldest)| oldest.time >= *since);
    if entries.len() as u64 >= LIMIT && reaches_back {
        out.findings.push(Finding::event(
            GROUP,
            Level::Warning,
            "signin_log_truncated",
            "sign-in log",
            format!(
                "the sign-in log has more than {LIMIT} entries since the last run; the oldest \
                 were not checked for sign-ins from outside the expected networks"
            ),
        ));
    }

    if let Some(start) = &window_start {
        let failed = entries
            .iter()
            .filter(|e| e.time >= *start && e.sign_in.as_ref().is_some_and(|s| !s.ok))
            .count() as u64;
        if failed > i.threshold {
            out.findings.push(Finding::condition(
                GROUP,
                Level::Warning,
                "failed_signins",
                "sign-in log",
                format!(
                    "{failed} failed sign-ins in the last {} minutes (limit {})",
                    i.window_minutes, i.threshold
                ),
            ));
        }
    }

    if let Some(since) = event_since {
        for e in entries.iter().filter(|e| e.time >= since) {
            let Some(s) = e.sign_in.as_ref().filter(|s| s.ok) else {
                continue;
            };
            match i.config.nas.expects(s.from) {
                Ok(true) => {}
                Ok(false) => {
                    let key = format!("{}|{}|{}", e.time, s.user, s.from);
                    if !i.seen.contains(&key) {
                        out.findings.push(Finding::event(
                            GROUP,
                            Level::Critical,
                            "external_signin",
                            &format!("{} from {}", s.user, s.from),
                            format!(
                                "{} signed in from {}, outside the expected networks, at {}",
                                s.user, s.from, e.time
                            ),
                        ));
                    }
                    out.seen.push(key);
                }
                Err(err) => {
                    out.covered = false;
                    out.findings.push(Finding::unreadable(
                        GROUP,
                        "signin_events",
                        "nas.allowed_networks",
                        "the expected networks",
                        err,
                    ));
                    break;
                }
            }
        }
    }
    out
}
