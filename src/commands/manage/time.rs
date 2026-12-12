use crate::context::Ctx;
use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};
use crate::model::{list, text};
use crate::outcome::{Outcome, safe};
use serde_json::{Value, json};

const API: &str = "SYNO.Core.Region.NTP";
/// Fields `set` wants back even when they do not change.
const FIELDS: [&str; 5] = [
    "timezone",
    "enable_ntp",
    "server",
    "date_format",
    "time_format",
];

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Show time zone and time server
    Show,
    /// Change time zone, time server or both
    #[command(group = clap::ArgGroup::new("what").required(true).multiple(true))]
    Set {
        /// DSM's name of the zone, e.g. `Taipei` or `Amsterdam`
        #[arg(long, group = "what")]
        timezone: Option<String>,
        /// Time server; also turns synchronisation on
        #[arg(long, group = "what", value_name = "SERVER")]
        ntp: Option<String>,
    },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let dsm = ctx.dsm.as_ref();
    match &args.command {
        None | Some(Command::Show) => Ok(shown(&load(dsm)?)),
        Some(Command::Set { timezone, ntp }) => set(dsm, timezone.as_deref(), ntp.as_deref()),
    }
}

fn load(dsm: &dyn Dsm) -> Result<Value> {
    dsm.call(&Call::read(API, "get").version(3))
}

fn shown(v: &Value) -> Outcome {
    let synchronised = text(v, "enable_ntp") == "ntp";
    let server = text(v, "server");
    let zone = text(v, "timezone");
    let source = if synchronised {
        format!("time server {}", safe(&server))
    } else {
        "set by hand, not synchronised".into()
    };
    let out = format!("time zone  {}\nclock      {source}\n", safe(&zone));
    Outcome::new(
        json!({"timezone": zone, "ntp": synchronised, "server": server}),
        out,
    )
    .with_exit(u8::from(!synchronised))
}

fn zone(dsm: &dyn Dsm, wanted: &str) -> Result<String> {
    let answer = dsm.call(&Call::read(API, "listzone").version(1))?;
    let zones: Vec<(String, String)> = list(&answer, "zonedata")
        .iter()
        .map(|z| (text(z, "value"), text(z, "display")))
        .collect();
    let wanted = wanted.trim().to_lowercase();
    if let Some(z) = zones.iter().find(|z| z.0.to_lowercase() == wanted) {
        return Ok(z.0.clone());
    }
    // `Asia/Taipei` -> Taipei
    let place = wanted.rsplit('/').next().unwrap_or_default();
    let near: Vec<String> = zones
        .iter()
        .filter(|z| !place.is_empty() && z.1.to_lowercase().contains(place))
        .take(8)
        .map(|z| safe(&z.0))
        .collect();
    Err(Error::Usage(if near.is_empty() {
        format!("DSM does not know the time zone {wanted:?}")
    } else {
        format!(
            "DSM does not know the time zone {wanted:?}; similar: {}",
            near.join(", ")
        )
    }))
}

fn set(dsm: &dyn Dsm, timezone: Option<&str>, ntp: Option<&str>) -> Result<Outcome> {
    let server = ntp.map(str::trim);
    let name_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':');
    if server.is_some_and(|s| s.is_empty() || s.starts_with('-') || !s.chars().all(name_char)) {
        return Err(Error::Usage(
            "a time server is one host name or address, e.g. pool.ntp.org".into(),
        ));
    }
    let mut wanted = load(dsm)?;
    if !wanted["timezone"].is_string() {
        return Err(Error::failed("DSM's time settings are not readable"));
    }
    if let Some(z) = timezone {
        wanted["timezone"] = json!(zone(dsm, z)?);
    }
    if let Some(s) = server {
        wanted["enable_ntp"] = json!("ntp");
        wanted["server"] = json!(s);
    }
    if text(&wanted, "enable_ntp") != "ntp" {
        // `set` would need the date and time as well and would move the clock.
        return Err(Error::failed(
            "the clock is set by hand: name a time server with --ntp as well",
        ));
    }
    let mut call = Call::write(API, "set").version(3);
    for field in FIELDS {
        if !wanted[field].is_null() {
            call = call.arg(field, wanted[field].clone());
        }
    }
    dsm.call(&call)?;
    let now = load(dsm)?;
    if let Some(f) = FIELDS.iter().find(|f| text(&now, f) != text(&wanted, f)) {
        return Err(Error::failed(format!(
            "DSM reported success, but {f} is {:?}",
            safe(&text(&now, f))
        )));
    }
    Ok(shown(&now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    fn nas(ntp: &'static str, keeps: bool) -> FakeDsm {
        let mut now = json!({"timezone": "Amsterdam", "enable_ntp": ntp, "server": "192.0.2.1",
            "date_format": "Y-m-d", "time_format": "H:i", "now": "x"});
        FakeDsm::new()
            .on(
                API,
                "listzone",
                json!({"zonedata": [{"value": "Taipei", "display": "(GMT+08:00) Taipei"}]}),
            )
            .handle(move |c| match c.method.as_str() {
                "get" => Some(Ok(now.clone())),
                "set" => {
                    if keeps {
                        for (k, v) in &c.params {
                            now[k] = v.clone();
                        }
                    }
                    Some(Ok(Value::Null))
                }
                _ => None,
            })
    }

    #[test]
    fn unchanged_fields_are_sent_back() {
        let dsm = nas("ntp", true);
        let o = set(&dsm, Some("taipei"), None).unwrap();
        assert_eq!(o.data["timezone"], "Taipei");
        let sent = &dsm.writes()[0].params;
        assert_eq!(sent["server"], "192.0.2.1");
        assert_eq!(sent["date_format"], "Y-m-d");
        assert_eq!(sent.len(), 5);
    }

    #[test]
    fn nothing_is_sent_for_a_bad_request() {
        let dsm = nas("ntp", true);
        let e = set(&dsm, Some("Asia/Taipei"), None).unwrap_err();
        assert!(e.to_string().contains("similar: Taipei"), "{e}");
        assert!(set(&dsm, None, Some("a b")).is_err());
        assert!(set(&dsm, None, Some("")).is_err());
        assert!(dsm.writes().is_empty());
        let dsm = nas("manual", true);
        assert!(set(&dsm, Some("Taipei"), None).is_err());
        assert!(dsm.writes().is_empty());
        assert!(set(&dsm, None, Some("pool.ntp.org")).is_ok());
    }

    #[test]
    fn a_setting_that_did_not_stick_is_a_failure() {
        assert!(set(&nas("ntp", false), None, Some("pool.ntp.org")).is_err());
    }
}
