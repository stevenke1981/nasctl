//! What DSM's status words for pools, volumes, disks and RAID members mean.
//!
//! Only `normal` is good. A word nobody here knows is a warning, never good: DSM has more
//! states than are listed (repairing, migrating, scrubbing ...), and most of them mean that
//! redundancy is reduced for a while.
use super::finding::Level;

/// Words that mean something is broken. Matched as parts of the status, so `sys_partition_crashed`
/// and `raid_crashed` count too.
const BROKEN: [&str; 12] = [
    "crash",
    "fail",
    "broke",
    "degrad",
    "fault",
    "critical",
    "damage",
    "lost",
    "missing",
    "dead",
    "read_only",
    "readonly",
];

pub fn broken(status: &str) -> bool {
    let s = status.to_lowercase();
    BROKEN.iter().any(|w| s.contains(w))
}

/// `Ok` for `normal`; `Unreadable` when DSM sent nothing.
pub fn classify(status: &str) -> Level {
    let s = status.trim();
    if s.is_empty() {
        Level::Unreadable
    } else if s == "normal" {
        Level::Ok
    } else if broken(s) {
        Level::Failure
    } else {
        Level::Warning
    }
}

/// A short explanation to put after the word itself.
pub fn explain(status: &str) -> String {
    let s = status.trim();
    if s.is_empty() {
        return "DSM did not report a status".into();
    }
    if s == "normal" {
        return "normal".into();
    }
    if broken(s) {
        return format!("status \"{s}\"");
    }
    format!("status \"{s}\" (not normal; redundancy may be reduced while it lasts)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_normal_is_good() {
        assert_eq!(classify("normal"), Level::Ok);
        assert_eq!(classify(""), Level::Unreadable);
        for bad in [
            "crashed",
            "degrade",
            "sys_partition_crashed",
            "FAILED",
            "read_only",
        ] {
            assert_eq!(classify(bad), Level::Failure, "{bad}");
        }
        for odd in ["repairing", "raid_syncing", "abnormal", "something new"] {
            assert_eq!(classify(odd), Level::Warning, "{odd}");
        }
    }
}
