use super::*;
use crate::model::advisories::Verdict;
use crate::secret::Secret;
use crate::testing::FakeDsm;
use std::io::{Read, Write};

fn healthy() -> FakeDsm {
    let admins = json!({"users": [{"name": "Ops"}]});
    let users = json!({"users": [{"name": "guest", "2fa_status": false},
                                 {"name": "ops", "2fa_status": true}]});
    let info = json!({"firmware_ver": "DSM 7.3.2-86009 Update 4"});
    FakeDsm::new()
        .on("SYNO.Core.System", "info", info)
        .on("SYNO.Core.Group.Member", "list", admins)
        .on("SYNO.Core.User", "list", users)
        .handle(|c| {
            let now = jiff::Timestamp::now().as_second();
            (c.api == "SYNO.Core.Region.NTP").then(|| Ok(json!({ "timestamp": now })))
        })
}

fn ctx(dsm: &FakeDsm) -> Ctx {
    let mut ctx = dsm.ctx();
    ctx.config.nas.origins = vec!["https://192.0.2.10:5001".into()];
    ctx.config.deploy.stage_dir = "/docker/.nasctl".into();
    ctx
}

fn diagnose(ctx: &Ctx) -> Outcome {
    report(ctx, check("credentials", Pass, "", ""))
}

/// The result of one check by name.
fn result(o: &Outcome, name: &str) -> String {
    let checks = o.data["checks"].as_array().unwrap();
    let found = checks.iter().find(|c| c["check"] == name).unwrap();
    found["result"].as_str().unwrap().to_string()
}

#[test]
fn a_healthy_nas_passes_and_nothing_is_written() {
    let dsm = healthy();
    let o = diagnose(&ctx(&dsm));
    for name in [
        "configuration",
        "staging folder",
        "address",
        "certificate",
        "sign-in",
        "administrator",
        "2-step verification",
        "clock",
    ] {
        assert_eq!(result(&o, name), "pass", "{name}: {}", o.text);
    }
    assert!(dsm.writes().is_empty());
}

#[test]
fn a_missing_staging_folder_is_a_warning() {
    for (folder, expected) in [(" ", "warn"), ("docker", "fail"), ("/docker/x", "pass")] {
        let mut ctx = ctx(&healthy());
        ctx.config.deploy.stage_dir = folder.into();
        let o = diagnose(&ctx);
        assert_eq!(result(&o, "staging folder"), expected);
        // It stops none of the other checks.
        assert_eq!(result(&o, "sign-in"), "pass");
    }
}

#[test]
fn problems_are_named_and_one_does_not_hide_the_others() {
    let dsm = healthy()
        .fails("SYNO.Core.User", "list", 117)
        .fails("SYNO.Core.System", "info", 105)
        .on("SYNO.Core.Region.NTP", "get", json!({"timestamp": "1000"}));
    let o = diagnose(&ctx(&dsm));
    assert_eq!(o.exit, 1);
    assert_eq!(result(&o, "administrator"), "fail");
    assert_eq!(result(&o, "2-step verification"), "warn");
    assert_eq!(result(&o, "clock"), "warn");
    assert!(o.text.contains("cannot be read"), "{}", o.text);
}

#[test]
fn missing_fields_are_not_shown_as_good() {
    let dsm = healthy()
        .on(
            "SYNO.Core.User",
            "list",
            json!({"users": [{"name": "ops"}]}),
        )
        .on("SYNO.Core.Group.Member", "list", json!(null))
        .on("SYNO.Core.Region.NTP", "get", json!({}));
    let o = diagnose(&ctx(&dsm));
    for name in ["administrator", "2-step verification", "clock"] {
        assert_eq!(result(&o, name), "warn", "{name}");
    }
}

#[test]
fn without_an_address_nothing_is_asked() {
    let dsm = healthy();
    let o = diagnose(&dsm.ctx());
    assert_eq!(result(&o, "configuration"), "fail");
    assert_eq!(result(&o, "sign-in"), "skip");
    assert_eq!(result(&o, "clock"), "skip");
    assert!(dsm.calls().is_empty());
}

/// Fails before there is a session.
struct NoSession(fn() -> Error);

impl Dsm for NoSession {
    fn call(&self, call: &Call) -> Result<Value> {
        panic!("{} without a session", call.label())
    }
    fn upload(&self, _: &Call, _: &str, _: u64, _: Box<dyn Read + Send>) -> Result<Value> {
        panic!("upload")
    }
    fn download(&self, _: &Call, _: &mut dyn Write) -> Result<u64> {
        panic!("download")
    }
    fn confirm_token(&self) -> Result<Secret> {
        panic!("confirm_token")
    }
    fn session(&self) -> Result<SessionInfo> {
        Err((self.0)())
    }
}

#[test]
fn each_failure_is_shown_at_its_step_and_stops_the_rest() {
    let changed = || Error::CertificateChanged {
        origin: "https://192.0.2.10:5001".into(),
        expected: "AA".into(),
        actual: "BB".into(),
    };
    type Case = (fn() -> Error, [&'static str; 3]);
    let cases: [Case; 4] = [
        (
            || Error::Unreachable("off".into()),
            ["fail", "skip", "skip"],
        ),
        (changed, ["pass", "fail", "skip"]),
        (|| Error::SignIn("wrong".into()), ["pass", "pass", "fail"]),
        (|| Error::AutoBlocked, ["pass", "pass", "fail"]),
    ];
    for (error, expected) in cases {
        let mut ctx = ctx(&FakeDsm::new());
        ctx.dsm = Box::new(NoSession(error));
        let o = diagnose(&ctx);
        let found = ["address", "certificate", "sign-in"].map(|n| result(&o, n));
        assert_eq!(found, expected, "{}", error());
        assert_eq!(result(&o, "administrator"), "skip");
        assert_eq!(o.exit, 1);
    }
}

#[test]
fn versions_are_judged_by_the_worst_advisory() {
    let v = DsmVersion::parse("7.3.2-86009-4").unwrap();
    let verdict = |state| Verdict {
        advisory: "SA-26:19",
        url: "https://www.synology.com/",
        state,
        fixed_in: None,
    };
    let level = |states: &[State], expected: &str| {
        let verdicts: Vec<_> = states.iter().copied().map(verdict).collect();
        judge_version(&v, expected, &verdicts).unwrap().0
    };
    assert_eq!(level(&[State::Patched], ""), Pass);
    assert_eq!(level(&[State::Patched, State::Vulnerable], ""), Fail);
    assert_eq!(level(&[State::NoFix], ""), Fail);
    assert_eq!(level(&[State::Unknown], ""), Warn);
    assert_eq!(level(&[State::Unknown, State::Patched], ""), Pass);
    assert_eq!(level(&[State::Unknown, State::Vulnerable], ""), Fail);
    assert_eq!(level(&[], ""), Warn);
    assert_eq!(level(&[State::Patched], "7.4-90075"), Warn);
    assert_eq!(level(&[State::Patched], "7.3.2-86009-4"), Pass);
    assert_eq!(level(&[State::Patched], "newest"), Warn);
}
