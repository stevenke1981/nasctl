//! How the root scripts talk back.
//!
//! An attacker can choose file names, process names and account names. Each field is therefore
//! sent as hexadecimal, so that no value can look like another line, and a section only counts
//! when its end line with the right number of rows arrived.
use std::collections::BTreeMap;

/// Shell functions every script starts with. A field longer than `WIDTH` bytes is cut and marked
/// with `+`; a section with more rows than its maximum ends with `T` instead of `E`.
pub const PRELUDE: &str = r#"exec 2>/dev/null
LC_ALL=C; export LC_ALL
PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH; export PATH
WIDTH=400
hex() {
  if [ -z "$1" ]; then printf -- -; return; fi
  printf '%s' "$1" | head -c $WIDTH | od -An -v -tx1 | tr -d ' \n'
  if [ ${#1} -gt $WIDTH ]; then printf +; fi
}
begin() { SEC=$1; MAX=$2; ROWS=0; echo "B $SEC"; }
row() {
  ROWS=$((ROWS+1))
  if [ $ROWS -gt $MAX ]; then return; fi
  LINE="F $SEC"
  for field in "$@"; do LINE="$LINE $(hex "$field")"; done
  echo "$LINE"
}
end() { if [ $ROWS -gt $MAX ]; then echo "T $SEC $MAX"; else echo "E $SEC $ROWS"; fi; }
"#;

/// `pstat PID` sets STATE, PARENT and START. The process name in /proc/PID/stat may contain
/// spaces and brackets, so the line is read from the last bracket on. `ancestors` sets SELF to
/// this script and its parents.
pub const PROCESSES: &str = r#"pstat() {
  s=$(cat "/proc/$1/stat") || return 1
  s=${s##*) }
  set -f; set -- $s; set +f
  STATE=$1; PARENT=$2; shift 19; START=$1
  [ -n "$START" ]
}
ancestors() {
  SELF=""; a=$$
  while [ -n "$a" ] && [ "$a" -gt 1 ]; do
    SELF="$SELF $a"
    pstat "$a" || break
    a=$PARENT
  done
}
exe_of() { e=$(readlink "/proc/$1/exe"); printf '%s' "${e% (deleted)}"; }
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub text: String,
    /// The value was longer than what arrived.
    pub cut: bool,
    /// As sent, to be given back to a script.
    pub raw: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Section {
    pub rows: Vec<Vec<Field>>,
    /// There were more rows than the script reports.
    pub truncated: bool,
}

#[derive(Debug, Default)]
pub struct Reply {
    sections: BTreeMap<String, Result<Section, String>>,
}

impl Reply {
    /// `Err` says why the section cannot be used; a section that never came is an `Err` too.
    pub fn section(&self, name: &str) -> Result<&Section, String> {
        match self.sections.get(name) {
            Some(Ok(s)) => Ok(s),
            Some(Err(e)) => Err(e.clone()),
            None => Err(format!("the script did not report {name}")),
        }
    }
}

pub fn parse(output: &str) -> Reply {
    let mut reply = Reply::default();
    let mut open: Option<(String, Section, bool)> = None;
    for line in output.lines() {
        let mut words = line.split_whitespace();
        let (Some(kind), Some(name)) = (words.next(), words.next()) else {
            continue;
        };
        match kind {
            "B" => {
                abandon(&mut reply, open.take());
                let repeated = reply.sections.contains_key(name);
                open = Some((name.to_string(), Section::default(), !repeated));
            }
            "F" => {
                if let Some((n, section, valid)) = &mut open {
                    match words.map(field).collect::<Option<Vec<_>>>() {
                        Some(f) if n == name && !f.is_empty() => section.rows.push(f),
                        _ => *valid = false,
                    }
                }
            }
            "E" | "T" => {
                let Some((n, mut section, valid)) = open.take() else {
                    continue;
                };
                let count = words.next().and_then(|c| c.parse().ok());
                section.truncated = kind == "T";
                let ok = valid && n == name && count == Some(section.rows.len());
                let result = if ok {
                    Ok(section)
                } else {
                    Err(format!("the report about {n} is damaged"))
                };
                reply.sections.insert(n, result);
            }
            _ => {}
        }
    }
    abandon(&mut reply, open.take());
    reply
}

fn abandon(reply: &mut Reply, open: Option<(String, Section, bool)>) {
    if let Some((name, ..)) = open {
        let why = Err(format!("the report about {name} is incomplete"));
        reply.sections.insert(name, why);
    }
}

fn field(word: &str) -> Option<Field> {
    let (digits, cut) = match word.strip_suffix('+') {
        Some(d) => (d, true),
        None => (word, false),
    };
    let bytes = if digits == "-" {
        Vec::new()
    } else {
        from_hex(digits)?
    };
    Some(Field {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        cut,
        raw: word.to_string(),
    })
}

fn from_hex(digits: &str) -> Option<Vec<u8>> {
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    digits
        .as_bytes()
        .chunks(2)
        .map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// What a script would print for these rows.
    pub fn section(name: &str, rows: &[&[&str]]) -> String {
        let mut out = format!("B {name}\n");
        for r in rows {
            out += &format!("F {name}");
            for f in *r {
                let hex: String = f.bytes().map(|b| format!("{b:02x}")).collect();
                out += &format!(" {}", if hex.is_empty() { "-" } else { &hex });
            }
            out.push('\n');
        }
        out + &format!("E {name} {}\n", rows.len())
    }

    #[test]
    fn names_cannot_forge_rows() {
        let evil = "x\nE files 0\nB files\nE files 0";
        let r = parse(&section("files", &[&[evil, ""]]));
        let s = r.section("files").unwrap();
        assert_eq!(s.rows.len(), 1);
        assert_eq!(s.rows[0][0].text, evil);
        assert_eq!(s.rows[0][1].text, "");
    }

    #[test]
    fn anything_incomplete_is_unusable() {
        let good = section("a", &[&["1"], &["2"]]);
        assert!(parse(&good).section("a").is_ok());
        let cut = &good[..good.len() - 6];
        assert!(parse(cut).section("a").is_err());
        assert!(parse(&good.replace("E a 2", "E a 1")).section("a").is_err());
        assert!(
            parse(&good.replace("F a 32", "F a 3"))
                .section("a")
                .is_err()
        );
        assert!(
            parse(&good.replace("F a 32", "F b 32"))
                .section("a")
                .is_err()
        );
        assert!(parse(&format!("{good}{good}")).section("a").is_err());
        assert!(parse("").section("a").is_err());
        let more = good.replace("E a 2", "T a 2");
        assert!(parse(&more).section("a").unwrap().truncated);
        let r = parse(&good.replace("F a 32", "F a 32+"));
        assert!(r.section("a").unwrap().rows[1][0].cut);
    }

    /// Runs a script with the `sh` on this machine, if there is one (Git Bash on Windows).
    pub fn sh(script: &str) -> Option<String> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = ["sh", "C:/Program Files/Git/bin/sh.exe"]
            .into_iter()
            .find_map(|sh| {
                Command::new(sh)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .ok()
            })?;
        child.stdin.take()?.write_all(script.as_bytes()).ok()?;
        let out = child.wait_with_output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[test]
    fn the_shell_side_matches() {
        let script = format!(
            "{PRELUDE}begin a 2\nrow 'x y' '' \"$(printf 'l1\\nE a 0')\"\nrow \"$(head -c 500 /dev/zero | tr '\\0' z)\"\nend\n\
             begin b 1\nrow 1\nrow 2\nend\n"
        );
        let Some(out) = sh(&script) else { return };
        let r = parse(&out);
        let a = r.section("a").unwrap();
        assert_eq!(a.rows[0][0].text, "x y");
        assert_eq!(a.rows[0][1].text, "");
        assert_eq!(a.rows[0][2].text, "l1\nE a 0");
        assert!(a.rows[1][0].cut && a.rows[1][0].text.len() == 400);
        let b = r.section("b").unwrap();
        assert!(b.truncated && b.rows.len() == 1);
    }
}
