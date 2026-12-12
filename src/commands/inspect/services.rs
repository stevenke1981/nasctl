//! `nasctl services`: which doors are open. A setting DSM does not report is shown as unreadable,
//! never as "off".
use super::finding::{Finding, Level, render, unreadable, verdict, worst};
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::Result;
use crate::model::{number, text};
use crate::outcome::Outcome;
use serde_json::{Value, json};

#[derive(Debug, clap::Args)]
pub struct Args {}

/// A switch that DSM sends as a bool, 0/1 or a word. The first key that is present wins.
fn toggle(v: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|k| match &v[*k] {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Some(true),
            "false" | "no" | "off" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

fn port(v: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| number(v, k))
        .map_or(String::new(), |p| format!(", port {p}"))
}

fn missing(subject: &str, what: &str) -> Finding {
    Finding::new(
        Level::Unreadable,
        "service",
        subject,
        format!("DSM's answer does not say whether {what} is on"),
    )
}

/// What to say about one switch: `on` is the finding when it is on, `off` when it is off.
fn switch(subject: &str, state: Option<bool>, on: (Level, String), off: &str) -> Finding {
    match state {
        None => missing(subject, subject),
        Some(true) => Finding::new(on.0, "service", subject, on.1),
        Some(false) => Finding::new(Level::Ok, "service", subject, off),
    }
}

fn smb_protocol(n: u64) -> String {
    match n {
        0 => "SMB1".into(),
        1 => "SMB2".into(),
        2 => "SMB2 with large MTU".into(),
        3 => "SMB3".into(),
        n => format!("protocol code {n}"),
    }
}

fn terminal(v: &Value) -> Vec<Finding> {
    vec![
        switch(
            "SSH",
            toggle(v, &["enable_ssh"]),
            (Level::Note, format!("on{}", port(v, &["ssh_port"]))),
            "off",
        ),
        switch(
            "Telnet",
            toggle(v, &["enable_telnet"]),
            (
                Level::Failure,
                "on: Telnet sends passwords in the clear; turn it off".into(),
            ),
            "off",
        ),
    ]
}

fn ftp(v: &Value) -> Vec<Finding> {
    let tls = toggle(v, &["enable_ftps"]);
    let on = if tls == Some(true) {
        (
            Level::Note,
            format!("on, FTPS available{}", port(v, &["portnum"])),
        )
    } else {
        (
            Level::Warning,
            format!(
                "on without FTPS: passwords cross the network readable{}",
                port(v, &["portnum"])
            ),
        )
    };
    vec![switch(
        "FTP",
        toggle(v, &["enable_ftp", "enable"]),
        on,
        "off",
    )]
}

fn sftp(v: &Value) -> Vec<Finding> {
    let on = (
        Level::Note,
        format!("on{}", port(v, &["sftp_port", "portnum"])),
    );
    vec![switch(
        "SFTP",
        toggle(v, &["enable", "enable_sftp"]),
        on,
        "off",
    )]
}

fn smb(v: &Value) -> Vec<Finding> {
    let min = number(v, "smb_min_protocol");
    let max = number(v, "smb_max_protocol");
    let range = match (min, max) {
        (Some(a), Some(b)) => format!("{} to {}", smb_protocol(a), smb_protocol(b)),
        (Some(a), None) => format!("from {}", smb_protocol(a)),
        (None, Some(b)) => format!("up to {}", smb_protocol(b)),
        (None, None) => "protocol range not reported".into(),
    };
    let on = match min {
        Some(0) => (
            Level::Warning,
            format!("on, {range}: SMB1 is allowed and is long obsolete"),
        ),
        Some(_) => (Level::Ok, format!("on, {range}")),
        None => (Level::Unreadable, format!("on, {range}")),
    };
    vec![switch(
        "SMB",
        toggle(v, &["enable_samba", "enable"]),
        on,
        "off",
    )]
}

fn simple(
    subject: &'static str,
    keys: &'static [&'static str],
    on: (Level, &'static str),
) -> impl Fn(&Value) -> Vec<Finding> {
    move |v| {
        vec![switch(
            subject,
            toggle(v, keys),
            (on.0, on.1.to_string()),
            "off",
        )]
    }
}

fn nfs(v: &Value) -> Vec<Finding> {
    let v4 = match toggle(v, &["enable_nfs_v4"]) {
        Some(true) => ", NFSv4 on",
        Some(false) => ", NFSv4 off",
        None => "",
    };
    vec![switch(
        "NFS",
        toggle(v, &["enable_nfs", "enable"]),
        (Level::Note, format!("on{v4}")),
        "off",
    )]
}

fn quickconnect(v: &Value) -> Vec<Finding> {
    let alias = text(v, "server_alias");
    let on = if alias.is_empty() {
        "on".to_string()
    } else {
        format!("on, ID {alias}")
    };
    vec![switch(
        "QuickConnect",
        toggle(v, &["enabled", "enable"]),
        (
            Level::Note,
            format!("{on}: reachable through Synology's relay from the internet"),
        ),
        "off",
    )]
}

fn autoblock(v: &Value) -> Vec<Finding> {
    let rule = match (number(v, "attempts"), number(v, "within_mins")) {
        (Some(a), Some(m)) => {
            format!("on: blocks an address after {a} failed sign-ins within {m} min")
        }
        _ => "on".to_string(),
    };
    vec![match toggle(v, &["enable"]) {
        None => missing("Auto block", "auto block"),
        Some(true) => Finding::new(Level::Ok, "service", "Auto block", rule),
        Some(false) => Finding::new(
            Level::Warning,
            "service",
            "Auto block",
            "off: nothing stops repeated password guessing",
        ),
    }]
}

fn dsm_web(v: &Value) -> Vec<Finding> {
    let http = number(v, "port");
    let https = number(v, "https_port");
    let ports = format!(
        "HTTP {}, HTTPS {}",
        http.map_or("?".into(), |p| p.to_string()),
        https.map_or("?".into(), |p| p.to_string())
    );
    let redirect = match toggle(v, &["enable_https_redirect", "https_redirect"]) {
        None => Finding::new(
            Level::Unreadable,
            "service",
            "DSM ports",
            format!("{ports}; HTTPS redirect not reported"),
        ),
        Some(true) => Finding::new(
            Level::Ok,
            "service",
            "DSM ports",
            format!("{ports}; HTTP is redirected to HTTPS"),
        ),
        Some(false) => Finding::new(
            Level::Warning,
            "service",
            "DSM ports",
            format!("{ports}; HTTP is not redirected, so sign-ins over HTTP are possible"),
        ),
    };
    vec![redirect]
}

type Judge = Box<dyn Fn(&Value) -> Vec<Finding>>;

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let services: Vec<(&str, &str, Judge)> = vec![
        ("SYNO.Core.Terminal", "SSH and Telnet", Box::new(terminal)),
        ("SYNO.Core.FileServ.FTP", "FTP", Box::new(ftp)),
        ("SYNO.Core.FileServ.FTP.SFTP", "SFTP", Box::new(sftp)),
        ("SYNO.Core.FileServ.SMB", "SMB", Box::new(smb)),
        (
            "SYNO.Core.FileServ.AFP",
            "AFP",
            Box::new(simple(
                "AFP",
                &["enable_afp", "enable"],
                (Level::Warning, "on: AFP is a legacy protocol"),
            )),
        ),
        ("SYNO.Core.FileServ.NFS", "NFS", Box::new(nfs)),
        (
            "SYNO.Backup.Service.NetworkBackup",
            "rsync",
            Box::new(simple(
                "rsync",
                &["enable", "enable_rsync", "rsync_enable"],
                (Level::Note, "on"),
            )),
        ),
        (
            "SYNO.Core.QuickConnect",
            "QuickConnect",
            Box::new(quickconnect),
        ),
        (
            "SYNO.Core.Security.AutoBlock",
            "Auto block",
            Box::new(autoblock),
        ),
        ("SYNO.Core.Web.DSM", "DSM ports", Box::new(dsm_web)),
    ];
    let mut findings = Vec::new();
    for (api, subject, judge) in &services {
        match ctx.dsm.call(&Call::read(*api, "get")) {
            Ok(v) => findings.extend(judge(&v)),
            Err(e) if e.is_unsupported() => findings.push(Finding::new(
                Level::Note,
                "service",
                *subject,
                "not offered by this DSM (the package or feature is absent)",
            )),
            Err(e) => findings.push(unreadable("service", *subject, &e)),
        }
    }
    let level = worst(&findings);
    Ok(Outcome::new(
        json!({"level": level, "verdict": verdict(level), "findings": findings}),
        format!("{}\n\n{}", verdict(level), render(&findings)),
    )
    .with_exit(level.exit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeDsm;

    fn quiet() -> FakeDsm {
        FakeDsm::new()
            .on(
                "SYNO.Core.Terminal",
                "get",
                json!({"enable_ssh": false, "enable_telnet": false}),
            )
            .on(
                "SYNO.Core.FileServ.FTP",
                "get",
                json!({"enable_ftp": false}),
            )
            .on(
                "SYNO.Core.FileServ.FTP.SFTP",
                "get",
                json!({"enable": false}),
            )
            .on(
                "SYNO.Core.FileServ.SMB",
                "get",
                json!({"enable_samba": true, "smb_min_protocol": 1, "smb_max_protocol": "3"}),
            )
            .on(
                "SYNO.Core.FileServ.AFP",
                "get",
                json!({"enable_afp": false}),
            )
            .on(
                "SYNO.Core.FileServ.NFS",
                "get",
                json!({"enable_nfs": false}),
            )
            .on(
                "SYNO.Backup.Service.NetworkBackup",
                "get",
                json!({"enable": false}),
            )
            .on("SYNO.Core.QuickConnect", "get", json!({"enabled": false}))
            .on(
                "SYNO.Core.Security.AutoBlock",
                "get",
                json!({"enable": true, "attempts": 10, "within_mins": 5}),
            )
            .on(
                "SYNO.Core.Web.DSM",
                "get",
                json!({"port": 5000, "https_port": 5001, "enable_https_redirect": true}),
            )
    }

    fn level(o: &Outcome, subject: &str) -> String {
        o.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["subject"] == subject)
            .unwrap_or_else(|| panic!("{subject}: {}", o.text))["level"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_quiet_nas_is_clean() {
        let d = quiet();
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert!(o.text.contains("SMB2 to SMB3"));
        assert!(d.writes().is_empty());
    }

    #[test]
    fn risky_settings_are_flagged() {
        let d = quiet()
            .on(
                "SYNO.Core.Terminal",
                "get",
                json!({"enable_ssh": true, "ssh_port": 2222, "enable_telnet": true}),
            )
            .on(
                "SYNO.Core.FileServ.FTP",
                "get",
                json!({"enable_ftp": true, "enable_ftps": false}),
            )
            .on(
                "SYNO.Core.FileServ.SMB",
                "get",
                json!({"enable_samba": true, "smb_min_protocol": 0, "smb_max_protocol": 3}),
            )
            .on(
                "SYNO.Core.Security.AutoBlock",
                "get",
                json!({"enable": false}),
            )
            .on(
                "SYNO.Core.Web.DSM",
                "get",
                json!({"port": 5000, "https_port": 5001, "enable_https_redirect": false}),
            );
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(level(&o, "Telnet"), "failure");
        assert_eq!(level(&o, "SSH"), "note");
        assert_eq!(level(&o, "FTP"), "warning");
        assert_eq!(level(&o, "SMB"), "warning");
        assert_eq!(level(&o, "Auto block"), "warning");
        assert_eq!(level(&o, "DSM ports"), "warning");
        assert!(o.text.contains("port 2222"));
    }

    #[test]
    fn a_missing_field_is_unreadable_not_off() {
        let d = quiet().on("SYNO.Core.Terminal", "get", json!({"enable_ssh": false}));
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(level(&o, "Telnet"), "unreadable");
        assert_eq!(o.exit, 1);
    }

    #[test]
    fn an_absent_feature_and_a_refused_call_differ() {
        let d = quiet().fails("SYNO.Core.FileServ.AFP", "get", 102).fails(
            "SYNO.Core.FileServ.NFS",
            "get",
            105,
        );
        let o = run(&d.ctx(), &Args {}).unwrap();
        assert_eq!(level(&o, "AFP"), "note");
        assert_eq!(level(&o, "NFS"), "unreadable");
        assert_eq!(level(&o, "SSH"), "ok", "the rest is still shown");
    }
}
