use crate::context::Ctx;
use crate::dsm::{Call, Effect};
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe};
use serde_json::Value;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// For example SYNO.Core.System
    pub api: String,
    /// For example info
    pub method: String,
    /// Parameters; a value that is JSON is sent as such, anything else as a string
    #[arg(value_name = "KEY=VALUE")]
    pub params: Vec<String>,
    /// API version; default: the highest one the NAS offers
    #[arg(long)]
    pub version: Option<u32>,
    /// Allow a method that may change the NAS
    #[arg(long)]
    pub write: bool,
}

/// Methods that only read, as far as DSM's naming goes.
fn only_reads(method: &str) -> bool {
    const EXACT: [&str; 9] = [
        "check", "count", "enum", "get", "getinfo", "info", "query", "stat", "status",
    ];
    const PREFIX: [&str; 5] = ["check_", "get_", "list", "load", "status_"];
    // `get_and_set` and the like.
    const CHANGES: [&str; 8] = [
        "set", "delete", "create", "update", "apply", "start", "stop", "clear",
    ];
    let method = method.to_ascii_lowercase();
    let reads = EXACT.contains(&method.as_str()) || PREFIX.iter().any(|p| method.starts_with(p));
    reads && !method.split('_').any(|word| CHANGES.contains(&word))
}

fn build(args: &Args) -> Result<Call> {
    let mut call = if args.write {
        Call::write(&args.api, &args.method)
    } else {
        Call::read(&args.api, &args.method)
    };
    call.version = args.version;
    for (i, param) in args.params.iter().enumerate() {
        // The text itself is not repeated: it may be a password without its `KEY=`.
        let (key, value) = param
            .split_once('=')
            .filter(|(key, _)| !key.is_empty())
            .ok_or_else(|| Error::Usage(format!("parameter {} is not KEY=VALUE", i + 1)))?;
        if matches!(key, "api" | "method" | "version" | "_sid" | "SynoToken") {
            return Err(Error::Usage(format!("{key} cannot be set as a parameter")));
        }
        let value = serde_json::from_str(value).unwrap_or_else(|_| Value::from(value));
        if call.params.insert(key.to_string(), value).is_some() {
            return Err(Error::Usage(format!("{key} is given twice")));
        }
    }
    Ok(call)
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    if args.api == "SYNO.API.Auth" {
        return Err(Error::Usage(
            "use `nasctl login` and `nasctl logout`; sign-ins are limited to one attempt there"
                .into(),
        ));
    }
    if !args.write && !only_reads(&args.method) {
        return Err(Error::Usage(format!(
            "{} {} may change the NAS: add --write if that is intended",
            args.api, args.method
        )));
    }
    let call = build(args)?;
    if call.effect == Effect::Write {
        ctx.confirm(&format!("Send {} to the NAS?", safe(&call.label())))?;
    }
    let data = ctx.dsm.call(&call)?;
    let text: String = format!("{data:#}")
        .lines()
        .map(|line| safe(line) + "\n")
        .collect();
    Ok(Outcome::new(data, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;
    use serde_json::json;

    fn args(method: &str, params: &[&str], write: bool) -> Args {
        Args {
            api: "SYNO.Core.X".into(),
            method: method.into(),
            params: params.iter().map(|s| s.to_string()).collect(),
            version: None,
            write,
        }
    }

    #[test]
    fn values_are_json_or_strings() {
        let dsm = FakeDsm::new().on("SYNO.Core.X", "get", json!({"a": "\u{202e}"}));
        let params = ["n=1", "s=text", "l=[\"a\"]", "q=\"1\"", "e=", "k=a=b"];
        let o = run(&dsm.ctx(), &args("get", &params, false)).unwrap();
        assert!(o.text.contains("\\u{202e}"), "{}", o.text);
        let call = &dsm.calls()[0];
        assert_eq!(call.effect, Effect::Read);
        assert_eq!(
            Value::Object(call.params.clone()),
            json!({"n": 1, "s": "text", "l": ["a"], "q": "1", "e": "", "k": "a=b"})
        );
    }

    #[test]
    fn nothing_is_sent_for_an_unknown_method_or_a_bad_parameter() {
        let dsm = FakeDsm::new();
        for method in ["set", "delete", "listen_and_delete", "get_and_set", "apply"] {
            let e = run(&dsm.ctx(), &args(method, &[], false)).unwrap_err();
            assert!(
                e.exit_code() == 2 && e.to_string().contains("--write"),
                "{method}"
            );
        }
        for params in [
            &["hunter2"][..],
            &["=hunter2"],
            &["a=1", "a=hunter2"],
            &["_sid=x"],
        ] {
            let e = run(&dsm.ctx(), &args("get", params, false)).unwrap_err();
            assert!(e.exit_code() == 2 && !e.to_string().contains("hunter2"));
        }
        let mut auth = args("login", &[], true);
        auth.api = "SYNO.API.Auth".into();
        assert_eq!(run(&dsm.ctx(), &auth).unwrap_err().exit_code(), 2);
        assert!(dsm.calls().is_empty());
    }

    #[test]
    fn reading_methods() {
        for m in [
            "get",
            "list",
            "list_all",
            "info",
            "load_info",
            "status",
            "getinfo",
            "check",
        ] {
            assert!(only_reads(m), "{m}");
        }
    }

    #[test]
    fn a_write_needs_confirmation() {
        let dsm = FakeDsm::new().on("SYNO.Core.X", "set", json!(null));
        let mut ctx = dsm.ctx();
        let e = run(&ctx, &args("set", &["a=1"], true)).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert!(dsm.calls().is_empty());
        ctx.yes = true;
        run(&ctx, &args("set", &["a=1"], true)).unwrap();
        assert_eq!(dsm.writes().len(), 1);
    }
}
