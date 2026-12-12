pub mod docker;
pub mod fs;
pub mod net;
pub mod root_exec;
mod secrets;
pub mod task;
pub mod time;
pub mod upgrade;

use crate::outcome::safe;

/// Text of several lines that came from the NAS, safe to print. Tabs stay.
fn safe_lines(text: &str) -> String {
    let line = |l: &str| l.split('\t').map(safe).collect::<Vec<_>>().join("\t") + "\n";
    text.lines().map(line).collect()
}

/// Reads a script that is to run as root on the NAS.
fn read_script(file: &std::path::Path) -> crate::error::Result<String> {
    use crate::error::Error;
    use std::io::Read;
    const LIMIT: u64 = 10 * 1024 * 1024;
    let shown = file.display();
    let mut bytes = vec![];
    let read = if file.as_os_str() == "-" {
        std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)
    } else {
        std::fs::File::open(file).and_then(|f| f.take(LIMIT + 1).read_to_end(&mut bytes))
    };
    read.map_err(|e| Error::Usage(format!("cannot read {shown}: {e}")))?;
    let usage = |why: &str| Err(Error::Usage(format!("{shown}: {why}")));
    if bytes.len() as u64 > LIMIT {
        return usage("larger than 10 MiB");
    }
    let Ok(script) = String::from_utf8(bytes) else {
        return usage("not a UTF-8 text file");
    };
    if script.trim().is_empty() {
        return usage("the script is empty");
    }
    if script.contains('\0') || script.starts_with('\u{feff}') {
        return usage("not a plain shell script (NUL byte or byte order mark)");
    }
    if script.contains("\r\n") {
        return usage("has Windows line endings, which /bin/sh takes for part of the commands");
    }
    if let Some(program) = script.lines().next().and_then(|l| l.strip_prefix("#!")) {
        let interpreter = program.trim().trim_end_matches(" -e");
        if !interpreter.ends_with("sh") {
            return usage("runs with /bin/sh on the NAS, but is written for another interpreter");
        }
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_that_sh_would_misread_are_refused() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("s");
        for bad in ["", "\n", "a\r\nb\r\n", "#!/usr/bin/env python3\n", "a\0"] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(read_script(&file).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        for good in ["id\n", "#!/bin/sh\nid\n", "#!/bin/bash -e\nid\n"] {
            std::fs::write(&file, good).unwrap();
            assert_eq!(read_script(&file).unwrap(), good);
        }
    }

    #[test]
    fn lines_from_the_nas() {
        assert_eq!(safe_lines("a\tb\r\n\u{1b}[2J"), "a\tb\n\\u{1b}[2J\n");
    }
}
