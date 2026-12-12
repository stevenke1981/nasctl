//! Synology security advisories and the builds that fix them. Owned by the security package.
//!
//! Every number comes from the "Affected Products" table of the advisory's own page, read on
//! [`CHECKED`]. Adding a newer advisory matters as much as a correct old one: a release that is
//! missing here is the one nasctl would wrongly call up to date.
use super::version::DsmVersion;
use serde::Serialize;

/// When the pages were last compared with the tables below.
pub const CHECKED: &str = "2026-12-13";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Patched,
    Vulnerable,
    /// Affected, and Synology offers no fix for this branch.
    NoFix,
    NotAffected,
    /// The advisory does not say anything about this version.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    /// For example `SA-26:19`.
    pub advisory: &'static str,
    pub url: &'static str,
    pub state: State,
    /// The release to install, when there is one.
    pub fixed_in: Option<String>,
}

struct Advisory {
    id: &'static str,
    url: &'static str,
}

macro_rules! advisory {
    ($name:ident, $id:literal, $page:literal) => {
        const $name: Advisory = Advisory {
            id: $id,
            url: concat!(
                "https://www.synology.com/en-global/security/advisory/",
                $page
            ),
        };
    };
}

advisory!(SA_24_20, "SA-24:20", "Synology_SA_24_20");
advisory!(SA_26_13, "SA-26:13", "Synology_SA_26_13");
advisory!(SA_26_14, "SA-26:14", "Synology_SA_26_14");
advisory!(SA_26_17, "SA-26:17", "Synology_SA_26_17");
advisory!(SA_26_18, "SA-26:18", "Synology_SA_26_18");
advisory!(SA_26_19, "SA-26:19", "Synology_SA_26_19");
advisory!(SA_26_20, "SA-26:20", "Synology_SA_26_20");
advisory!(SA_26_21, "SA-26:21", "Synology_SA_26_21");
advisory!(SA_26_22, "SA-26:22", "Synology_SA_26_22");

/// One row of an advisory: `DSM 7.3` (`micro` is `None`) also covers 7.3.2, `DSM 7.2.1` does not
/// cover 7.2.2.
struct DsmFix {
    major: u32,
    minor: u32,
    micro: Option<u32>,
    fix: &'static str,
}

const fn all(major: u32, minor: u32, fix: &'static str) -> DsmFix {
    DsmFix {
        major,
        minor,
        micro: None,
        fix,
    }
}

const fn only(major: u32, minor: u32, micro: u32, fix: &'static str) -> DsmFix {
    DsmFix {
        major,
        minor,
        micro: Some(micro),
        fix,
    }
}

const DSM: &[(Advisory, &[DsmFix])] = &[
    (
        SA_24_20,
        &[
            only(7, 2, 2, "7.2.2-72806-1"),
            only(7, 2, 1, "7.2.1-69057-6"),
            only(7, 2, 0, "7.2-64570-4"),
            all(7, 1, "7.1.1-42962-7"),
            all(6, 2, "6.2.4-25556-8"),
        ],
    ),
    (
        SA_26_13,
        &[
            all(7, 4, "7.4-90075"),
            all(7, 3, "7.3.2-86009-4"),
            only(7, 2, 2, "7.2.2-72806-9"),
            only(7, 2, 1, "7.2.1-69057-12"),
        ],
    ),
    (
        SA_26_18,
        &[all(7, 4, "7.4.1-90080-1"), all(7, 3, "7.3.2-86009-5")],
    ),
    (
        SA_26_19,
        &[
            all(7, 4, "7.4.1-90080-1"),
            all(7, 3, "7.3.2-86009-5"),
            only(7, 2, 2, "7.2.2-72806-10"),
            only(7, 2, 1, "7.2.1-69057-13"),
            // This page says "DSM 7.2" and names the two releases above, so 7.2 itself is
            // affected and has to move to one of them.
            only(7, 2, 0, "7.2.1-69057-13"),
        ],
    ),
    (SA_26_20, NOVEMBER),
    (SA_26_21, NOVEMBER),
];

/// SA-26:20 and SA-26:21 were fixed by the same releases.
const NOVEMBER: &[DsmFix] = &[
    all(7, 4, "7.4.1-90080-2"),
    all(7, 3, "7.3.2-86009-6"),
    only(7, 2, 2, "7.2.2-72806-11"),
    only(7, 2, 1, "7.2.1-69057-14"),
    all(7, 1, "7.1.1-42962-10"),
    all(6, 2, "6.2.4-25556-9"),
];

/// One verdict for each DSM advisory that is tracked.
pub fn dsm(version: &DsmVersion) -> Vec<Verdict> {
    DSM.iter()
        .map(|(advisory, rows)| {
            let row = rows.iter().find(|r| {
                (r.major, r.minor) == (version.major, version.minor)
                    && r.micro.is_none_or(|m| m == version.micro)
            });
            Verdict {
                advisory: advisory.id,
                url: advisory.url,
                state: row.map_or(State::Unknown, |r| dsm_state(version, r.fix)),
                fixed_in: row.map(|r| r.fix.to_string()),
            }
        })
        .collect()
}

fn dsm_state(v: &DsmVersion, fix: &str) -> State {
    let Some(fix) = DsmVersion::parse(fix) else {
        return State::Unknown;
    };
    match v.micro.cmp(&fix.micro) {
        std::cmp::Ordering::Less => State::Vulnerable,
        std::cmp::Ordering::Equal if (v.build, v.update) >= (fix.build, fix.update) => {
            State::Patched
        }
        std::cmp::Ordering::Equal => State::Vulnerable,
        std::cmp::Ordering::Greater if v.build > fix.build => State::Patched,
        // A later release with an older build does not exist; do not draw conclusions from it.
        std::cmp::Ordering::Greater => State::Unknown,
    }
}

#[derive(Clone, Copy)]
enum On {
    Any,
    /// "DSM 7.2 or above"
    From72,
    /// "DSM 7.0 - 7.1"
    From70To71,
    Dsm62,
    Dsm73And74,
    Dsm721And722,
}

impl On {
    fn covers(self, v: &DsmVersion) -> bool {
        let branch = (v.major, v.minor);
        match self {
            On::Any => true,
            On::From72 => branch >= (7, 2),
            On::From70To71 => branch == (7, 0) || branch == (7, 1),
            On::Dsm62 => branch == (6, 2),
            On::Dsm73And74 => branch == (7, 3) || branch == (7, 4),
            On::Dsm721And722 => branch == (7, 2) && (v.micro == 1 || v.micro == 2),
        }
    }
}

#[derive(Clone, Copy)]
enum Says {
    NotAffected,
    NoFix,
    FixedIn(&'static str),
    /// Like `FixedIn`, for packages whose DSM branches have separate build series
    /// (`0948`, `10948`, `21435`): a build outside `first..=last` belongs to another branch.
    FixedInSeries(&'static str, u64, u64),
}

use On::*;
use Says::*;

type PackageRow = (&'static [&'static str], &'static [(On, Says)]);

const PACKAGES: &[(Advisory, &[PackageRow])] = &[
    (
        SA_26_14,
        &[
            (
                &["Calendar"],
                &[
                    (From72, FixedInSeries("3.0.4-21435", 20000, 29999)),
                    (From70To71, FixedInSeries("2.4.8-10948", 10000, 19999)),
                    (Dsm62, FixedInSeries("2.4.8-0948", 0, 9999)),
                ],
            ),
            (&["HyperBackup"], &[(Any, NotAffected)]),
            (
                &["MailStation"],
                &[
                    (From72, FixedInSeries("30000002.3.19-20333", 20000, 29999)),
                    (
                        From70To71,
                        FixedInSeries("30000002.3.19-10333", 10000, 19999),
                    ),
                    (Dsm62, FixedInSeries("30000002.3.19-0333", 0, 9999)),
                ],
            ),
            (&["PHP7.3"], &[(Any, NoFix)]),
            (
                &["PHP7.4"],
                &[
                    (From72, FixedIn("7.4.33-0131")),
                    (From70To71, FixedIn("7.4.33-0122")),
                    (Dsm62, FixedInSeries("7.4.33-0010", 0, 99)),
                ],
            ),
            (
                &["PHP8.0"],
                &[
                    (From72, FixedIn("8.0.30-0122")),
                    (From70To71, FixedIn("8.0.30-0104")),
                ],
            ),
            (&["PHP8.1"], &[(Any, FixedIn("8.1.34-0120"))]),
            (&["PHP8.2"], &[(Any, FixedIn("8.2.35-0171"))]),
            (&["PHP8.3"], &[(Any, FixedIn("8.3.36-0051"))]),
            (&["PHP8.4"], &[(Any, FixedIn("8.4.27-0051"))]),
        ],
    ),
    (
        SA_26_17,
        &[(
            // The second spelling was used before DSM 7.
            &["PlexMediaServer", "Plex Media Server"],
            &[
                (Dsm73And74, FixedIn("1.43.5.11079-720011079")),
                (Dsm721And722, FixedIn("1.43.5.11079-700011079")),
            ],
        )],
    ),
    (
        SA_26_22,
        &[
            (&["HyperBackup"], &[(Any, NotAffected)]),
            (&["MailStation"], &[(Any, NotAffected)]),
            (&["PHP8.2"], &[(From72, FixedIn("8.2.36-0172"))]),
            (&["PHP8.3"], &[(Any, FixedIn("8.3.37-0052"))]),
            (&["PHP8.4"], &[(Any, FixedIn("8.4.28-0052"))]),
        ],
    ),
];

/// Package ids that at least one tracked advisory names.
pub fn tracked_packages() -> Vec<&'static str> {
    let mut ids: Vec<_> = PACKAGES
        .iter()
        .flat_map(|(_, rows)| rows.iter().map(|(ids, _)| ids[0]))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Verdicts for an installed package; empty when no tracked advisory names it.
pub fn package(id: &str, version: &str, dsm: &DsmVersion) -> Vec<Verdict> {
    let named = |ids: &[&str]| ids.iter().any(|i| i.eq_ignore_ascii_case(id));
    PACKAGES
        .iter()
        .filter_map(|(advisory, rows)| {
            let (_, says) = rows.iter().find(|(ids, _)| named(ids))?;
            let says = says.iter().find(|(on, _)| on.covers(dsm)).map(|(_, s)| *s);
            let (state, fixed_in) = match says {
                None => (State::Unknown, None),
                Some(NotAffected) => (State::NotAffected, None),
                Some(NoFix) => (State::NoFix, None),
                Some(FixedIn(fix)) => (package_state(version, fix, 0, u64::MAX), Some(fix)),
                Some(FixedInSeries(fix, first, last)) => {
                    (package_state(version, fix, first, last), Some(fix))
                }
            };
            Some(Verdict {
                advisory: advisory.id,
                url: advisory.url,
                state,
                fixed_in: fixed_in.map(str::to_string),
            })
        })
        .collect()
}

fn package_state(version: &str, fix: &str, first: u64, last: u64) -> State {
    let (Some(have), Some(want)) = (package_version(version), package_version(fix)) else {
        return State::Unknown;
    };
    if have.0 < want.0 {
        State::Vulnerable
    } else if !(first..=last).contains(&have.1) {
        State::Unknown
    } else if have >= want {
        State::Patched
    } else {
        State::Vulnerable
    }
}

/// `8.2.35-0171` as ([8, 2, 35], 171).
fn package_version(text: &str) -> Option<(Vec<u64>, u64)> {
    let (release, build) = text.trim().rsplit_once('-')?;
    let release = release
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    Some((release, build.parse().ok()?))
}

/// Whether at least one advisory says something about this version. An advisory never names a
/// branch that came out after it, so a single silent one is only worth a note: warning about it
/// would never end. When all of them are silent, nothing at all is known about the version.
pub fn knows_version(verdicts: &[Verdict]) -> bool {
    verdicts.iter().any(|v| v.state != State::Unknown)
}

/// The worst state: vulnerable, no fix, unknown, patched, not affected. `Unknown` when empty.
pub fn overall(verdicts: &[Verdict]) -> State {
    const WORST_FIRST: [State; 5] = [
        State::Vulnerable,
        State::NoFix,
        State::Unknown,
        State::Patched,
        State::NotAffected,
    ];
    WORST_FIRST
        .into_iter()
        .find(|s| verdicts.iter().any(|v| v.state == *s))
        .unwrap_or(State::Unknown)
}

#[cfg(test)]
mod tests;
