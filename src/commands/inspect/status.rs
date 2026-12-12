//! `nasctl status`: what this NAS is, which DSM it runs and what the security advisories say.
use super::finding::{Finding, Level, render, verdict, worst};
use crate::context::Ctx;
use crate::error::Result;
use crate::model::advisories::{self, State, Verdict};
use crate::model::system::SystemInfo;
use crate::model::version::DsmVersion;
use crate::outcome::{Outcome, safe};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let info = SystemInfo::load(ctx.dsm.as_ref())?;
    Ok(report(&info, &ctx.config.nas.latest_dsm))
}

pub fn uptime_text(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match (d, h) {
        (0, 0) => format!("{m} min"),
        (0, _) => format!("{h} h {m} min"),
        _ => format!("{d} d {h} h {m} min"),
    }
}

fn advisory_level(s: State) -> Level {
    match s {
        State::Vulnerable | State::NoFix => Level::Failure,
        State::Unknown => Level::Unreadable,
        State::Patched | State::NotAffected => Level::Ok,
    }
}

fn advisory_findings(verdicts: &[Verdict]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = verdicts.iter().map(advisory_finding).collect();
    // An advisory that does not name this branch is a note, unless none of them does: then
    // nothing is known about this version.
    if verdicts.iter().any(|v| v.state != State::Unknown) {
        for f in findings.iter_mut().filter(|f| f.level == Level::Unreadable) {
            f.level = Level::Note;
        }
    }
    findings
}

fn advisory_finding(v: &Verdict) -> Finding {
    let detail = match (v.state, &v.fixed_in) {
        (State::Vulnerable, Some(f)) => format!("this version is affected; fixed in {f}"),
        (State::Vulnerable, None) => "this version is affected".to_string(),
        (State::NoFix, _) => "affected, and Synology offers no fix for this branch".into(),
        (State::Patched, _) => "affected releases are fixed in this version".into(),
        (State::NotAffected, _) => "this version is not affected".into(),
        (State::Unknown, _) => {
            "the advisory says nothing about this version; it may be affected".into()
        }
    };
    Finding::new(
        advisory_level(v.state),
        "advisory",
        format!("{} {}", v.advisory, v.url),
        detail,
    )
}

pub fn report(info: &SystemInfo, latest_dsm: &str) -> Outcome {
    let mut findings = Vec::new();
    let mut verdicts: Vec<Verdict> = Vec::new();
    match info.version {
        None => findings.push(Finding::new(
            Level::Unreadable,
            "dsm",
            "version",
            format!(
                "cannot read the DSM version from {:?}; advisories were not checked",
                info.firmware
            ),
        )),
        Some(v) => {
            verdicts = advisories::dsm(&v);
            if verdicts.is_empty() {
                findings.push(Finding::new(
                    Level::Unreadable,
                    "advisory",
                    "security advisories",
                    "this build of nasctl has no advisory data; the DSM version was not checked against any",
                ));
            }
            findings.extend(advisory_findings(&verdicts));
            if !latest_dsm.trim().is_empty() {
                findings.push(match DsmVersion::parse(latest_dsm) {
                    None => Finding::new(
                        Level::Unreadable,
                        "dsm",
                        "update",
                        format!("nas.latest_dsm = {latest_dsm:?} is not a DSM version such as 7.4.1-90080-1"),
                    ),
                    Some(latest) if v < latest => Finding::new(
                        Level::Warning,
                        "dsm",
                        "update",
                        format!("running {v}; nas.latest_dsm says {latest} is out"),
                    ),
                    Some(latest) => Finding::new(
                        Level::Ok,
                        "dsm",
                        "update",
                        format!("running {v}, at or past nas.latest_dsm {latest}"),
                    ),
                });
            }
        }
    }
    let level = worst(&findings);
    let overall = if verdicts.is_empty() {
        Level::Unreadable
    } else {
        level
    };
    let or_unknown = |s: &str| {
        if s.is_empty() {
            "not reported".to_string()
        } else {
            safe(s)
        }
    };
    let mut text = format!(
        "Model:   {}\nDSM:     {}\nCPU:     {}{}\nMemory:  {}\nUptime:  {}\nNAS time: {}\n\n{}\n\n{}",
        or_unknown(&info.model),
        or_unknown(&info.firmware),
        or_unknown(&info.cpu),
        info.cpu_cores
            .map_or(String::new(), |c| format!(", {c} cores")),
        info.ram_mb
            .map_or("not reported".into(), |m| format!("{m} MB")),
        info.uptime_secs.map_or("not reported".into(), uptime_text),
        or_unknown(&info.time),
        verdict(overall),
        render(&findings),
    );
    if text.ends_with("\n\n") {
        text.pop();
    }
    Outcome::new(
        json!({"level": overall, "verdict": verdict(overall), "system": info,
               "advisories": verdicts, "findings": findings}),
        text,
    )
    .with_exit(overall.exit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    fn dsm(fw: &str) -> FakeDsm {
        FakeDsm::new().on(
            "SYNO.Core.System",
            "info",
            json!({"model": "DS920+", "firmware_ver": fw, "up_time": "50:10:00",
                   "ram_size": 4096, "cpu_vendor": "Intel", "cpu_cores": "4",
                   "time": "2026-12-13 10:00:00", "serial": "SN-SECRET"}),
        )
    }

    #[test]
    fn a_version_is_judged_by_the_advisories() {
        for (version, exit, level) in [
            ("DSM 7.2.1-69057 Update 5", 1, "failure"),
            // No advisory knows this one.
            ("DSM 9.0-99999", 1, "unreadable"),
            // One advisory does not name 7.4, the others are fixed.
            ("DSM 7.4.1-90080 Update 2", 0, "note"),
        ] {
            let o = run(&dsm(version).ctx(), &Args {}).unwrap();
            assert_eq!(
                (o.exit, &o.data["level"]),
                (exit, &json!(level)),
                "{version}"
            );
        }
        let o = run(&dsm("DSM 7.2.1-69057 Update 5").ctx(), &Args {}).unwrap();
        assert!(
            o.text.contains("Model:   DS920+") && o.text.contains("2 d 2 h 10 min"),
            "{}",
            o.text
        );
        assert!(!o.text.contains("SN-SECRET") && !o.data.to_string().contains("SN-SECRET"));
    }

    #[test]
    fn an_unreadable_version_cannot_be_checked() {
        let o = run(&dsm("garbage").ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.contains("advisories were not checked"));
    }

    #[test]
    fn the_configured_latest_release_is_compared() {
        let info = SystemInfo::parse(&json!({"firmware_ver": "7.2.1-69057-5"}));
        let o = report(&info, "7.4.1-90080-1");
        let all = o.data["findings"].to_string();
        assert!(all.contains("is out"), "{all}");
        let o = report(&info, "nonsense");
        assert!(o.data["findings"].to_string().contains("not a DSM version"));
    }

    #[test]
    fn verdict_states_map_to_levels() {
        assert_eq!(advisory_level(State::NoFix), Level::Failure);
        assert_eq!(advisory_level(State::Unknown), Level::Unreadable);
        assert_eq!(advisory_level(State::Patched), Level::Ok);
        let f = advisory_finding(&Verdict {
            advisory: "SA-26:19",
            url: "https://example.invalid/a",
            state: State::Vulnerable,
            fixed_in: Some("7.2.2-72806".into()),
        });
        assert_eq!(f.level, Level::Failure);
        assert!(f.detail.contains("fixed in 7.2.2-72806"));
    }

    #[test]
    fn a_failed_call_is_an_error_not_an_empty_report() {
        assert!(run(&FakeDsm::new().ctx(), &Args {}).is_err());
    }
}
