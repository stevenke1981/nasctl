//! `nasctl beep [status|off]`: why the NAS beeps, and silence the current beep.
use super::finding::Level;
use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Option<Action>,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// Say whether the NAS beeps and why (the default)
    Status,
    /// Silence the beep that is sounding now; the cause stays
    Off,
}

/// What `BeepControl get` says. The field names are not documented; anything that is not
/// understood leaves `beeping` empty, which callers treat as "unknown", never as "quiet".
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Beep {
    pub beeping: Option<bool>,
    pub reasons: Vec<String>,
}

const FLAGS: [&str; 4] = ["is_beeping", "beeping", "beep_on", "beep"];
const WORDS: [&str; 3] = ["status", "beep_status", "state"];
const REASONS: [&str; 5] = ["reason", "beep_reason", "reasons", "reason_list", "events"];

fn flag(v: &Value) -> Option<bool> {
    if let Some(b) = FLAGS.iter().find_map(|k| v[*k].as_bool()) {
        return Some(b);
    }
    WORDS
        .iter()
        .find_map(|k| v[*k].as_str())
        .and_then(|s| match s.trim().to_lowercase().as_str() {
            "beeping" | "on" | "true" | "running" => Some(true),
            "off" | "none" | "idle" | "stopped" | "normal" | "false" => Some(false),
            _ => None,
        })
}

fn reason_words(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            let s = s.trim();
            if !s.is_empty() && !s.eq_ignore_ascii_case("none") {
                out.push(s.to_string());
            }
        }
        Value::Array(items) => items.iter().for_each(|i| reason_words(i, out)),
        Value::Object(_) => {
            let named = ["reason", "type", "name"]
                .iter()
                .find_map(|k| v[*k].as_str())
                .map(|s| Value::String(s.to_string()));
            if let Some(n) = named {
                reason_words(&n, out);
            }
        }
        _ => {}
    }
}

impl Beep {
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        Ok(Self::parse(&dsm.call(
            &Call::read("SYNO.Core.Hardware.BeepControl", "get").version(1),
        )?))
    }

    pub fn parse(v: &Value) -> Self {
        let mut reasons = Vec::new();
        REASONS
            .iter()
            .for_each(|k| reason_words(&v[*k], &mut reasons));
        let beeping = match (flag(v), reasons.is_empty()) {
            (Some(true), _) | (None, false) => Some(true),
            (Some(false), true) => Some(false),
            // "Quiet, but here are reasons": the answer contradicts itself.
            (Some(false), false) => None,
            (None, true) => None,
        };
        Beep { beeping, reasons }
    }

    /// `volume_or_cache_crash` and `volume_crash` mean a crashed volume.
    pub fn is_failure(reason: &str) -> bool {
        let r = reason.to_lowercase();
        r.contains("crash")
    }

    pub fn level(&self) -> Level {
        match self.beeping {
            None => Level::Unreadable,
            Some(false) => Level::Ok,
            Some(true) if self.reasons.iter().any(|r| Self::is_failure(r)) => Level::Failure,
            Some(true) => Level::Warning,
        }
    }

    pub fn describe(&self) -> String {
        match self.beeping {
            None => "DSM's answer about the beep was not understood; it may be beeping".into(),
            Some(false) => "not beeping".into(),
            Some(true) if self.reasons.is_empty() => "beeping, DSM gives no reason".into(),
            Some(true) => format!(
                "beeping: {}",
                self.reasons
                    .iter()
                    .map(|r| explain(r))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    }
}

fn explain(reason: &str) -> String {
    match reason.to_lowercase().as_str() {
        "volume_or_cache_crash" | "volume_crash" => {
            format!("{reason} (a volume or the SSD cache has crashed)")
        }
        "fan_fail" => format!("{reason} (a fan has failed)"),
        _ => reason.to_string(),
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match args.action {
        None | Some(Action::Status) => status(ctx),
        Some(Action::Off) => off(ctx),
    }
}

fn status(ctx: &Ctx) -> Result<Outcome> {
    let b = Beep::load(ctx.dsm.as_ref())?;
    let level = b.level();
    Ok(Outcome::new(
        json!({"level": level, "beep": b}),
        format!("{}\n", safe(&b.describe())),
    )
    .with_exit(level.exit()))
}

fn off(ctx: &Ctx) -> Result<Outcome> {
    let before = Beep::load(ctx.dsm.as_ref())?;
    match before.beeping {
        Some(false) => {
            return Ok(Outcome::new(
                json!({"silenced": false, "beep": before}),
                "It is not beeping; nothing was sent.\n",
            ));
        }
        None => {
            return Err(Error::failed(
                "cannot tell from DSM's answer whether or why the NAS beeps, so nothing was sent",
            ));
        }
        Some(true) => {}
    }
    // A crashed volume or an unexplained beep is an alarm: silencing it hides it, not the cause.
    let known_minor =
        !before.reasons.is_empty() && !before.reasons.iter().any(|r| Beep::is_failure(r));
    if !known_minor {
        ctx.confirm(&format!(
            "The NAS is {}. Silencing hides the alarm, not the cause. Silence it?",
            safe(&before.describe())
        ))?;
    }
    ctx.dsm
        .call(&Call::write("SYNO.Core.Hardware.BeepControl", "stop_beep").version(1))?;
    let after = Beep::load(ctx.dsm.as_ref())?;
    match after.beeping {
        Some(false) => {}
        Some(true) => {
            return Err(Error::failed(
                "DSM accepted the request but still reports that the NAS is beeping",
            ));
        }
        None => {
            return Err(Error::failed(
                "the request was sent, but DSM's answer afterwards cannot show whether the beep stopped",
            ));
        }
    }
    Ok(Outcome::new(
        json!({"silenced": true, "cause_remains": before.reasons, "before": before}),
        format!(
            "Silenced the current beep. Cause still present: {}. It can start again.\n",
            safe(&before.describe())
        ),
    )
    .with_exit(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    fn beeping_dsm() -> FakeDsm {
        let state = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let s = state.clone();
        FakeDsm::new()
            .handle(move |c| {
                (c.method == "stop_beep").then(|| {
                    s.store(false, std::sync::atomic::Ordering::SeqCst);
                    Ok(Value::Null)
                })
            })
            .handle(move |c| {
                (c.method == "get").then(|| {
                    let on = state.load(std::sync::atomic::Ordering::SeqCst);
                    Ok(json!({"beeping": on, "reason": if on { "volume_crash" } else { "" }}))
                })
            })
    }

    #[test]
    fn what_is_understood_and_what_is_not() {
        let b = Beep::parse(&json!({"reason": ["fan_fail"]}));
        assert_eq!((b.beeping, b.level()), (Some(true), Level::Warning));
        let b = Beep::parse(
            &json!({"is_beeping": true, "reasons": [{"reason": "volume_or_cache_crash"}]}),
        );
        assert_eq!(b.level(), Level::Failure);
        assert_eq!(Beep::parse(&json!({"status": "off"})).level(), Level::Ok);
        assert_eq!(
            Beep::parse(&json!({"is_beeping": false})).level(),
            Level::Ok
        );
        for odd in [
            json!({}),
            json!(null),
            json!({"x": 1}),
            json!({"beeping": false, "reason": "fan_fail"}),
        ] {
            assert_eq!(Beep::parse(&odd).level(), Level::Unreadable, "{odd}");
        }
    }

    #[test]
    fn off_asks_first_when_a_volume_has_crashed() {
        let d = beeping_dsm();
        let e = off(&d.ctx()).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert!(d.writes().is_empty());
    }

    #[test]
    fn off_silences_checks_and_says_the_cause_remains() {
        let d = beeping_dsm();
        let mut ctx = d.ctx();
        ctx.yes = true;
        let o = off(&ctx).unwrap();
        assert_eq!(d.writes().len(), 1);
        assert_eq!(o.data["silenced"], true);
        assert!(o.text.contains("Cause still present") && o.text.contains("volume_crash"));
        assert_eq!(o.exit, 1);
        // Quiet now: nothing more is sent.
        let o = off(&ctx).unwrap();
        assert_eq!(d.writes().len(), 1);
        assert_eq!(o.data["silenced"], false);
    }

    #[test]
    fn a_beep_that_does_not_stop_is_not_reported_as_silenced() {
        let d = FakeDsm::new()
            .on(
                "SYNO.Core.Hardware.BeepControl",
                "get",
                json!({"beeping": true, "reason": "fan_fail"}),
            )
            .on("SYNO.Core.Hardware.BeepControl", "stop_beep", Value::Null);
        let e = off(&d.ctx()).unwrap_err();
        assert!(e.to_string().contains("still reports"), "{e}");
        assert_eq!(
            d.writes().len(),
            1,
            "a known minor reason needs no question"
        );
    }

    #[test]
    fn an_answer_nobody_understands_blocks_silencing() {
        let d = FakeDsm::new().on("SYNO.Core.Hardware.BeepControl", "get", json!({"?": 1}));
        assert!(off(&d.ctx()).is_err());
        assert!(d.writes().is_empty());
        assert_eq!(status(&d.ctx()).unwrap().exit, 1);
    }
}
