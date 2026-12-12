//! Is this disk healthy? Used by `health` and by `storage` (a pool whose members are all
//! present is still at risk when one of them reports bad sectors).
use super::finding::Level;
use super::states;
use crate::model::storage::Disk;

/// nasctl's own limits, not the maker's: drives rated higher exist, so these are conservative
/// warnings, not proof of damage.
const TEMP_WARNING: u64 = 55;
const TEMP_FAILURE: u64 = 65;

#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    /// The worst level of any problem; `Ok` only when every part was readable and fine.
    pub level: Level,
    pub problems: Vec<String>,
    /// What was seen, including what DSM did not report.
    pub facts: String,
}

pub fn assess(d: &Disk) -> Assessment {
    let mut level = Level::Ok;
    let mut problems = Vec::new();
    let mut add = |l: Level, text: String| {
        level = level.min(l);
        if l != Level::Note {
            problems.push(text);
        }
    };

    let status_level = match d.status.trim() {
        // A disk that holds no data yet; not a fault.
        "initialized" | "not_initialized" => Level::Note,
        s => states::classify(s),
    };
    if status_level != Level::Ok {
        add(status_level, states::explain(&d.status));
    }

    let smart = match d.smart.trim() {
        "" => {
            add(Level::Unreadable, "SMART status not reported".into());
            "not reported"
        }
        "normal" => "normal",
        s => {
            let l = if states::broken(s) || s.contains("bad") {
                Level::Failure
            } else {
                Level::Warning
            };
            add(l, format!("SMART status \"{s}\""));
            s
        }
    };

    let sectors = match d.bad_sectors {
        Some(0) => "0 bad sectors".to_string(),
        Some(n) => {
            add(
                Level::Warning,
                format!("{n} uncorrectable sectors; back up and plan a replacement"),
            );
            format!("{n} bad sectors")
        }
        None => "bad sectors not reported".into(),
    };

    let temp = match d.celsius {
        Some(t) => {
            if t >= TEMP_FAILURE {
                add(Level::Failure, format!("{t} C is far too hot"));
            } else if t >= TEMP_WARNING {
                add(Level::Warning, format!("{t} C is hot"));
            }
            format!("{t} C")
        }
        None => "temperature not reported".into(),
    };

    let status = if d.status.trim().is_empty() {
        "not reported"
    } else {
        d.status.trim()
    };
    Assessment {
        level,
        problems,
        facts: format!("status {status}, SMART {smart}, {temp}, {sectors}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Disk {
        Disk {
            status: "normal".into(),
            smart: "normal".into(),
            celsius: Some(34),
            bad_sectors: Some(0),
            ..Disk::default()
        }
    }

    #[test]
    fn a_good_disk_is_ok() {
        let a = assess(&good());
        assert_eq!(a.level, Level::Ok);
        assert!(a.problems.is_empty());
    }

    #[test]
    fn every_kind_of_damage_is_reported() {
        let mut d = good();
        d.bad_sectors = Some(8);
        assert_eq!(assess(&d).level, Level::Warning);
        let mut d = good();
        d.smart = "failing".into();
        assert_eq!(assess(&d).level, Level::Failure);
        let mut d = good();
        d.status = "crashed".into();
        assert_eq!(assess(&d).level, Level::Failure);
        let mut d = good();
        d.celsius = Some(58);
        assert_eq!(assess(&d).level, Level::Warning);
        d.celsius = Some(70);
        assert_eq!(assess(&d).level, Level::Failure);
    }

    #[test]
    fn missing_answers_are_not_good_news() {
        let mut d = good();
        d.smart = String::new();
        assert_eq!(assess(&d).level, Level::Unreadable);
        let a = assess(&Disk::default());
        assert_eq!(a.level, Level::Unreadable);
        assert!(a.facts.contains("not reported"));
        let mut d = good();
        d.bad_sectors = None;
        d.celsius = None;
        let a = assess(&d);
        assert_eq!(a.level, Level::Ok);
        assert!(a.facts.contains("bad sectors not reported"), "{}", a.facts);
        d.status = "something_new".into();
        assert_eq!(assess(&d).level, Level::Warning);
    }
}
