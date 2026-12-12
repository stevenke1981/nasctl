use super::*;
use State::{NoFix, NotAffected, Patched, Unknown, Vulnerable};

fn dsm_states(version: &str) -> Vec<(&'static str, State)> {
    dsm(&DsmVersion::parse(version).unwrap())
        .into_iter()
        .map(|v| (v.advisory, v.state))
        .collect()
}

fn one(version: &str, advisory: &str) -> State {
    dsm_states(version)
        .into_iter()
        .find(|(a, _)| *a == advisory)
        .unwrap()
        .1
}

fn pkg(id: &str, version: &str, dsm: &str, advisory: &str) -> State {
    package(id, version, &DsmVersion::parse(dsm).unwrap())
        .into_iter()
        .find(|v| v.advisory == advisory)
        .unwrap()
        .state
}

#[test]
fn every_release_in_the_tables_can_be_parsed() {
    for (a, rows) in DSM {
        for r in *rows {
            let v = DsmVersion::parse(r.fix).unwrap();
            assert_eq!((v.major, v.minor), (r.major, r.minor), "{}", a.id);
            assert_eq!(dsm_state(&v, r.fix), Patched, "{}", r.fix);
        }
    }
    for (_, rows) in PACKAGES {
        for (_, says) in rows.iter().flat_map(|(_, s)| s.iter()) {
            if let FixedIn(fix) | FixedInSeries(fix, ..) = says {
                assert!(package_version(fix).is_some(), "{fix}");
            }
            if let FixedInSeries(fix, first, last) = says {
                assert_eq!(package_state(fix, fix, *first, *last), Patched);
            }
        }
    }
}

#[test]
fn the_build_before_the_fix_is_vulnerable_and_the_fix_is_patched() {
    for (before, fixed, advisory) in [
        ("7.4.1-90080 Update 1", "7.4.1-90080-2", "SA-26:21"),
        ("7.3.2-86009-5", "7.3.2-86009-6", "SA-26:20"),
        ("7.2.2-72806-10", "7.2.2-72806-11", "SA-26:21"),
        ("7.2.1-69057-13", "7.2.1-69057-14", "SA-26:20"),
        ("7.1.1-42962-9", "7.1.1-42962-10", "SA-26:21"),
        ("6.2.4-25556-8", "6.2.4-25556-9", "SA-26:20"),
        ("7.4.1-90080", "7.4.1-90080-1", "SA-26:19"),
        ("7.3.2-86009-4", "7.3.2-86009-5", "SA-26:18"),
        ("7.3.2-86009-3", "7.3.2-86009-4", "SA-26:13"),
        ("7.2-64570-3", "7.2-64570-4", "SA-24:20"),
    ] {
        assert_eq!(one(before, advisory), Vulnerable, "{before} {advisory}");
        assert_eq!(one(fixed, advisory), Patched, "{fixed} {advisory}");
    }
}

#[test]
fn a_build_number_from_another_branch_proves_nothing() {
    // 72806 and 81180 are larger than 69057, the fixed build of 7.2.1.
    assert_eq!(one("7.2.1-69057-5", "SA-24:20"), Vulnerable);
    assert_eq!(one("7.2.2-72806", "SA-24:20"), Vulnerable);
    assert_eq!(one("7.3-81180", "SA-26:13"), Vulnerable);
    assert_eq!(one("7.4-90099", "SA-26:19"), Vulnerable);
    assert_eq!(one("7.2-64570-4", "SA-26:19"), Vulnerable);
}

#[test]
fn branches_an_advisory_does_not_name_are_unknown() {
    assert_eq!(one("7.2.2-72806-11", "SA-26:18"), Unknown);
    assert_eq!(one("7.0.1-42218-6", "SA-24:20"), Unknown);
    assert_eq!(one("7.1.1-42962-10", "SA-26:13"), Unknown);
    assert_eq!(one("7.3.2-86009-6", "SA-24:20"), Unknown);
    for (advisory, state) in dsm_states("7.5-99999") {
        assert_eq!(state, Unknown, "{advisory}");
    }
    for (advisory, state) in dsm_states("7.2.3-99999") {
        assert_eq!(state, Unknown, "{advisory}");
    }
}

#[test]
fn one_advisory_that_names_the_branch_is_enough_to_know_the_version() {
    let knows = |v: &str| knows_version(&dsm(&DsmVersion::parse(v).unwrap()));
    // No advisory from 2024 names 7.4; that of 2026 do.
    assert!(knows("7.4.1-90080-2"));
    assert!(!knows("9.0-99999"));
    assert!(!knows_version(&[]));
}

#[test]
fn later_releases_of_a_branch_are_patched() {
    assert_eq!(one("7.4.1-90080", "SA-26:13"), Patched);
    assert_eq!(one("7.4.2-90100", "SA-26:21"), Patched);
    assert_eq!(one("7.4.2-90000", "SA-26:21"), Unknown);
}

#[test]
fn packages_are_compared_with_the_series_of_their_dsm_branch() {
    const A: &str = "SA-26:14";
    assert_eq!(pkg("Calendar", "3.0.4-21435", "7.3.2-86009", A), Patched);
    assert_eq!(pkg("Calendar", "3.0.4-21434", "7.3.2-86009", A), Vulnerable);
    assert_eq!(pkg("Calendar", "2.4.8-10948", "7.1.1-42962", A), Patched);
    assert_eq!(pkg("Calendar", "2.4.8-10948", "7.2.1-69057", A), Vulnerable);
    // Left over from before an update of DSM, or the other way round.
    assert_eq!(pkg("Calendar", "2.4.8-10500", "6.2.4-25556", A), Unknown);
    assert_eq!(pkg("Calendar", "3.0.4-0948", "7.1.1-42962", A), Unknown);
    let mail = |v, d| pkg("MailStation", v, d, A);
    assert_eq!(mail("30000002.3.19-20333", "7.4.1-90080"), Patched);
    assert_eq!(mail("30000002.3.18-20320", "7.4.1-90080"), Vulnerable);
    assert_eq!(mail("30000002.3.19-0333", "6.2.4-25556"), Patched);
    assert_eq!(mail("20191126-0280", "6.2.4-25556"), Vulnerable);
    assert_eq!(pkg("PHP7.4", "7.4.33-0122", "7.1.1-42962", A), Patched);
    assert_eq!(pkg("PHP7.4", "7.4.33-0122", "7.2.2-72806", A), Vulnerable);
    assert_eq!(pkg("PHP7.4", "7.4.33-0118", "6.2.4-25556", A), Unknown);
    assert_eq!(pkg("PHP8.0", "8.0.30-0122", "6.2.4-25556", A), Unknown);
    assert_eq!(pkg("PHP7.3", "7.3.33-9999", "7.4.1-90080", A), NoFix);
    assert_eq!(pkg("PHP8.1", "8.1.34-0119", "7.4.1-90080", A), Vulnerable);
    assert_eq!(pkg("PHP8.1", "8.1.34", "7.4.1-90080", A), Unknown);
}

#[test]
fn a_later_advisory_overrules_an_earlier_fix() {
    let v = package(
        "PHP8.3",
        "8.3.36-0051",
        &DsmVersion::parse("7.4.1-90080").unwrap(),
    );
    assert_eq!(v.len(), 2);
    assert_eq!(overall(&v), Vulnerable);
    assert_eq!(v[1].fixed_in.as_deref(), Some("8.3.37-0052"));
}

#[test]
fn plex_depends_on_the_dsm_branch() {
    let plex = |v, d| pkg("PlexMediaServer", v, d, "SA-26:17");
    assert_eq!(plex("1.43.5.11079-720011079", "7.3.2-86009"), Patched);
    assert_eq!(plex("1.43.5.11079-700011079", "7.3.2-86009"), Vulnerable);
    assert_eq!(plex("1.43.5.11079-700011079", "7.2.1-69057"), Patched);
    assert_eq!(plex("1.43.3.10861-720010861", "7.4.1-90080"), Vulnerable);
    assert_eq!(plex("1.43.5.11079-700011079", "7.1.1-42962"), Unknown);
    assert_eq!(plex("1.43.6.1-720099999", "7.5-99999"), Unknown);
}

#[test]
fn unnamed_packages_have_no_verdict() {
    let v = DsmVersion::parse("7.4.1-90080").unwrap();
    assert!(package("Git", "2.1-1", &v).is_empty());
    assert_eq!(overall(&[]), Unknown);
    assert_eq!(overall(&package("HyperBackup", "x", &v)), NotAffected);
    assert!(tracked_packages().contains(&"PHP8.4"));
}
