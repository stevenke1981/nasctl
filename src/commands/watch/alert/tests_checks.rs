use super::tests::{T0, args, codes, findings, healthy, run_at};
use super::*;
use crate::config::Config;
use serde_json::json;

#[test]
fn configured_checks() {
    let dir = tempfile::tempdir().unwrap();
    let dsm = healthy()
        .on(
            "SYNO.Core.Package",
            "list",
            json!({"packages": [
                {"id": "Docker", "additional": {"installed_info": {"volume_path": "/volume2/@appstore/Docker"}}},
                {"id": "Plex", "additional": {"installed_info": {"volume_path": "/volume1/@appstore/Plex"}}},
                {"id": "Mystery", "additional": {"installed_info": {}}},
                {"id": "Core", "additional": {"startable": false, "installed_info": {}}},
            ]}),
        )
        .handle(|c| {
            (c.api == "SYNO.FileStation.List").then(|| {
                let path = c.params["folder_path"].as_str().unwrap().to_string();
                match path.as_str() {
                    "/cam" => Ok(json!({"files": [
                        {"path": "/cam/old.mp4", "isdir": false, "additional": {"time": {"mtime": T0 - 7200}}},
                        {"path": "/cam/day", "isdir": true, "additional": {"time": {"mtime": T0 - 3600}}}]})),
                    "/cam/day" => Ok(json!({"files": [
                        {"path": "/cam/day/new.mp4", "isdir": false, "additional": {"time": {"mtime": T0 - 600}}}]})),
                    "/empty" => Ok(json!({"files": []})),
                    "/backup" => Ok(json!({"files": [
                        {"path": "/backup/a", "isdir": false, "additional": {"time": {"mtime": T0 - 4 * 3600}}}]})),
                    _ => Err(crate::testing::dsm_error(c, 408)),
                }
            })
        });
    let o = run_at(&dsm, dir.path(), T0, &args(), |ctx| {
        ctx.config.nas.latest_dsm = "7.4.1-90080-1".into();
        ctx.config.alert.package_volume = "/volume1".into();
        let f = |path: &str, minutes| crate::config::WatchedFolder {
            path: path.into(),
            max_age_minutes: minutes,
        };
        ctx.config.alert.folders = vec![
            f("/cam", 30),
            f("/empty", 30),
            f("/backup", 60),
            f("/missing", 30),
            f("/cam", 0),
        ];
    });
    let all = findings(&o);
    let has = |code: &str, subject: &str| {
        all.iter()
            .any(|f| f["code"] == code && f["subject"] == subject)
    };
    assert!(has("dsm_outdated", "dsm"), "{all:?}");
    assert!(has("package_volume", "Docker"));
    assert!(!has("package_volume", "Plex"));
    assert!(!has("package_volume", "Core"));
    assert!(has("packages_unreadable", "packages"));
    assert!(
        !has("folder_stale", "/cam"),
        "the newest file is in the subfolder: {all:?}"
    );
    assert!(has("folder_stale", "/empty"));
    assert!(has("folder_stale", "/backup"));
    assert!(has("folder_unreadable", "/missing"));
    assert!(
        has("folder_unreadable", "/cam"),
        "max_age_minutes 0 is a mistake in the configuration"
    );

    let o = run_at(&healthy(), dir.path(), T0, &args(), |ctx| {
        ctx.config.nas.latest_dsm = "newest".into()
    });
    assert!(codes(&o).contains(&"config_unreadable".to_string()));
}

#[test]
fn the_snapshot_findings() {
    use crate::model::snapshots::ShareSnapshots;
    let cfg = Config::default();
    let share = |name: &str| ShareSnapshots {
        share: name.into(),
        lock_supported: true,
        ..ShareSnapshots::default()
    };
    let good = ShareSnapshots {
        schedule_enabled: Some(true),
        newest_scheduled_hours: Some(3.0),
        // The snapshots still come, so DSM's list of features must be wrong.
        locked: true,
        lock_supported: false,
        ..share("good")
    };
    let stale = ShareSnapshots {
        schedule_enabled: Some(true),
        newest_scheduled_hours: Some(40.0),
        ..share("stale")
    };
    let off = ShareSnapshots {
        schedule_enabled: Some(false),
        ..share("off")
    };
    let none = share("none");
    let locked = ShareSnapshots {
        schedule_enabled: Some(true),
        newest_scheduled_hours: Some(40.0),
        locked: true,
        lock_supported: false,
        ..share("locked")
    };
    let broken = ShareSnapshots {
        unreadable: Some("DSM error 105".into()),
        ..share("broken")
    };
    let waiting = ShareSnapshots {
        schedule_enabled: Some(true),
        ..share("waiting")
    };
    let found = conditions::snapshot_findings(
        Ok(vec![good, stale, off, none, locked, broken, waiting]),
        &cfg,
    );
    let got: Vec<(String, String)> = found
        .iter()
        .map(|f| (f.code.clone(), f.subject.clone()))
        .collect();
    let want = [
        ("snapshot_stale", "stale"),
        ("snapshot_off", "off"),
        ("snapshot_no_schedule", "none"),
        ("snapshot_lock_unsupported", "locked"),
        ("snapshot_stale", "locked"),
        ("snapshot_unreadable", "broken"),
        ("snapshot_none", "waiting"),
    ];
    assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
    assert_eq!(found[3].level, Level::Critical);
    assert!(found[5].unreadable);

    let missing = conditions::snapshot_findings(
        Err(crate::testing::dsm_error(&Call::read("A", "b"), 102)),
        &cfg,
    );
    assert_eq!(
        (missing[0].code.as_str(), missing[0].level),
        ("snapshots_unavailable", Level::Info)
    );
    let broken = conditions::snapshot_findings(Err(Error::failed("boom")), &cfg);
    assert!(broken[0].unreadable && broken[0].level == Level::Warning);
}

#[test]
fn advisories_that_are_not_patched() {
    use crate::model::advisories::{State, Verdict};
    use crate::model::version::DsmVersion;
    let v = DsmVersion::parse("7.2.1-69057").unwrap();
    let verdict = |state, fixed_in: Option<&str>| Verdict {
        advisory: "SA-26:19",
        url: "https://example.invalid/advisory",
        state,
        fixed_in: fixed_in.map(String::from),
    };
    let found = conditions::verdict_findings(
        &v,
        &[
            verdict(State::Vulnerable, Some("7.2.1-69057 Update 8")),
            verdict(State::NoFix, None),
            verdict(State::Unknown, None),
            verdict(State::Patched, None),
            verdict(State::NotAffected, None),
        ],
    );
    let codes: Vec<_> = found.iter().map(|f| (f.code.as_str(), f.level)).collect();
    assert_eq!(
        codes,
        [
            ("dsm_vulnerable", Level::Critical),
            ("dsm_no_fix", Level::Warning),
        ]
    );
    // Nothing is known about this version at all.
    let unknown = conditions::verdict_findings(&v, &[verdict(State::Unknown, None)]);
    assert_eq!(unknown[0].code, "dsm_advisory_unknown");
    assert_eq!(unknown[0].level, Level::Warning);
    assert!(found[0].message.contains("install 7.2.1-69057 Update 8"));
}
