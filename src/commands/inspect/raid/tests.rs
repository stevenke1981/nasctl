use super::*;
use serde_json::json;

fn storage(kind: &str, pool_status: &str, designed: u64, members: &[(&str, u64, &str)]) -> Storage {
    let devices: Vec<_> = members
        .iter()
        .map(|(id, slot, st)| json!({"id": id, "slot": slot, "status": st}))
        .collect();
    let normal = members.iter().filter(|m| m.2 == "normal").count();
    let disks: Vec<_> = members
        .iter()
        .enumerate()
        .map(|(i, (id, _, _))| {
            json!({"id": id, "longName": format!("Drive {}", i + 1), "status": "normal",
                   "smart_status": "normal", "temp": 35, "unc": 0})
        })
        .collect();
    Storage::parse(&json!({
        "storagePools": [{"id": "pool_1", "status": pool_status, "device_type": kind,
            "raids": [{"raidPath": "/dev/md2", "designedDiskCount": designed,
                       "normalDevCount": normal, "devices": devices}]}],
        "volumes": [{"id": "volume_1", "status": "normal", "pool_path": "pool_1"}],
        "disks": disks,
    }))
}

fn one(s: &Storage) -> PoolReport {
    analyze(s).remove(0)
}

#[test]
fn a_complete_raid5_can_lose_one_disk() {
    let r = one(&storage(
        "raid_5",
        "normal",
        3,
        &[
            ("sata1", 0, "normal"),
            ("sata2", 1, "normal"),
            ("sata3", 2, "normal"),
        ],
    ));
    assert_eq!(r.level, Level::Ok);
    assert_eq!(
        r.margin,
        Margin::Spare {
            disks: 1,
            certain: true
        }
    );
    assert!(r.next_step.contains("not a backup"));
    assert_eq!(r.volumes, ["volume_1 (normal)"]);
}

#[test]
fn a_missing_member_is_named_by_position_and_uses_up_the_margin() {
    let r = one(&storage(
        "raid_5",
        "degrade",
        3,
        &[("sata1", 0, "normal"), ("sata3", 2, "normal")],
    ));
    assert_eq!(r.level, Level::Failure);
    assert_eq!(r.raids[0].missing_slots, Some(vec![1]));
    assert_eq!(
        r.margin,
        Margin::Spare {
            disks: 0,
            certain: true
        }
    );
    assert!(
        r.explanation.contains("array position(s) 1 empty"),
        "{}",
        r.explanation
    );
    assert!(r.next_step.contains("Back up"), "{}", r.next_step);
    assert!(!r.next_step.contains("Do not initialize or format"));
}

#[test]
fn past_the_margin_the_advice_is_to_touch_nothing() {
    let r = one(&storage("raid_5", "crashed", 3, &[("sata1", 0, "normal")]));
    assert_eq!(r.margin, Margin::Exceeded);
    assert_eq!(r.level, Level::Failure);
    assert!(r.next_step.contains("Do not initialize"), "{}", r.next_step);
    let r = one(&storage("raid_0", "normal", 2, &[("sata1", 0, "normal")]));
    assert_eq!(r.margin, Margin::Exceeded);
    assert_eq!(r.level, Level::Failure);
}

#[test]
fn a_present_member_that_is_not_normal_counts_as_lost() {
    let r = one(&storage(
        "raid_6",
        "normal",
        4,
        &[
            ("sata1", 0, "normal"),
            ("sata2", 1, "crashed"),
            ("sata3", 2, "normal"),
            ("sata4", 3, "normal"),
        ],
    ));
    assert_eq!(r.raids[0].healthy, 3);
    assert_eq!(r.raids[0].missing_slots, Some(vec![]));
    assert_eq!(
        r.margin,
        Margin::Spare {
            disks: 1,
            certain: true
        }
    );
    assert_eq!(r.level, Level::Failure);
    assert!(
        r.explanation.contains("Drive 2 is crashed"),
        "{}",
        r.explanation
    );
}

#[test]
fn tolerance_by_type() {
    assert_eq!(tolerance("shr_with_2_disk_protect", 5), Some((2, true)));
    assert_eq!(tolerance("shr_with_1_disk_protect", 5), Some((1, true)));
    assert_eq!(tolerance("raid_1", 3), Some((2, true)));
    assert_eq!(tolerance("basic", 1), Some((0, true)));
    assert_eq!(tolerance("raid_10", 4), Some((1, false)));
    assert_eq!(tolerance("shr", 4), None);
    assert_eq!(tolerance("", 4), None);
}

#[test]
fn raid10_with_two_lost_is_unknown_not_exceeded() {
    let r = one(&storage(
        "raid_10",
        "degrade",
        4,
        &[("sata1", 0, "normal"), ("sata2", 1, "normal")],
    ));
    assert_eq!(r.margin, Margin::Unknown);
    assert_eq!(r.level, Level::Failure);
    let r = one(&storage(
        "raid_10",
        "normal",
        4,
        &[
            ("sata1", 0, "normal"),
            ("sata2", 1, "normal"),
            ("sata3", 2, "normal"),
            ("sata4", 3, "normal"),
        ],
    ));
    assert_eq!(
        r.margin,
        Margin::Spare {
            disks: 1,
            certain: false
        }
    );
}

#[test]
fn an_unknown_type_stays_unknown_and_the_pool_is_still_complete() {
    let r = one(&storage(
        "raid_xyz",
        "normal",
        2,
        &[("sata1", 0, "normal"), ("sata2", 1, "normal")],
    ));
    assert_eq!(r.margin, Margin::Unknown);
    assert_eq!(r.level, Level::Ok);
    assert!(r.explanation.contains("not known to nasctl"));
}

#[test]
fn reuse_arrays_are_old_arrays_and_never_ok() {
    let mut s = storage("", "normal", 2, &[("sata1", 0, "normal")]);
    s.pools[0].id = "reuse_1".into();
    let mut second = s.pools[0].clone();
    second.id = "reuse_2".into();
    s.pools.push(second);
    let reports = analyze(&s);
    assert_eq!(reports.len(), 2);
    for r in &reports {
        assert!(!r.configured);
        assert_eq!(r.level, Level::Failure, "one of two members is gone");
        assert!(r.explanation.contains("old array"));
        assert!(r.explanation.contains("different old arrays"));
        assert!(r.next_step.contains("Do not initialize"));
    }
}

#[test]
fn a_member_disk_with_bad_sectors_is_not_hidden_by_a_normal_pool() {
    let mut s = storage(
        "raid_1",
        "normal",
        2,
        &[("sata1", 0, "normal"), ("sata2", 1, "normal")],
    );
    s.disks[1].bad_sectors = Some(120);
    let r = one(&s);
    assert_eq!(r.level, Level::Warning);
    assert!(
        r.disk_problems[0].starts_with("Drive 2:"),
        "{:?}",
        r.disk_problems
    );
    assert!(r.next_step.contains("member disk reports trouble"));
}

#[test]
fn missing_numbers_do_not_make_up_good_news_or_bad_news() {
    // No designed count: nothing can be said about the margin.
    let r = one(&storage("raid_5", "normal", 0, &[("sata1", 0, "normal")]));
    assert_eq!(r.margin, Margin::Unknown);
    // No member list but a count of normal devices.
    let s = Storage::parse(
        &json!({"storagePools": [{"id": "pool_1", "status": "normal",
        "device_type": "raid_5", "raids": [{"designedDiskCount": 3, "normalDevCount": 3}]}]}),
    );
    let r = one(&s);
    assert_eq!(r.raids[0].missing_slots, None);
    assert_eq!(
        r.margin,
        Margin::Spare {
            disks: 1,
            certain: true
        }
    );
    // No status at all.
    let s = Storage::parse(&json!({"storagePools": [{"id": "pool_1"}]}));
    assert_eq!(one(&s).level, Level::Unreadable);
}

#[test]
fn rebuilding_is_a_warning_with_a_reason_to_wait() {
    let r = one(&storage(
        "raid_5",
        "repairing",
        3,
        &[
            ("sata1", 0, "normal"),
            ("sata2", 1, "normal"),
            ("sata3", 2, "normal"),
        ],
    ));
    assert_eq!(r.level, Level::Warning);
    assert!(r.next_step.contains("Let it finish"));
}
