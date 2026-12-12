//! Finds what looks like a password, token or key in scripts and compose files. A heuristic: it
//! keeps accidents from happening, it proves nothing.

const MASK: &str = "***";
const IN_NAME: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "requirepass",
    "secret",
    "token",
    "credential",
    "apikey",
];
/// Beginnings of well-known token formats.
const TOKENS: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "sk-",
    "eyJ",
];
const NOT_SECRET: &[&str] = &["true", "false", "yes", "no", "on", "off", "null", "~", "0", "1"];

struct Finding {
    /// Where the value begins in the line.
    start: usize,
    /// Lines that follow and are indented more than this belong to the value.
    indent: usize,
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_secret_name(name: &str) -> bool {
    if matches!(name, "PWD" | "OLDPWD") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if IN_NAME.iter().any(|s| lower.contains(s)) {
        return true;
    }
    let words: Vec<&str> = lower
        .split(['_', '-', '.'])
        .filter(|w| !w.is_empty())
        .collect();
    words.iter().any(|w| matches!(*w, "pass" | "pwd" | "psk"))
        || words.len() > 1 && matches!(words.last(), Some(&("key" | "auth")))
}

/// Whether the text after a separator is a value worth hiding, not a reference or a switch.
fn is_secret_value(value: &str) -> bool {
    let value = value.trim_start_matches([' ', '\t', '"', '\'', '\\']);
    let word: &str = value
        .split([' ', '\t', '"', '\'', ',', '}', ']', ';'])
        .next()
        .unwrap_or_default();
    if word.is_empty() || word.starts_with('#') || NOT_SECRET.contains(&word) {
        return false;
    }
    let Some(reference) = value.strip_prefix('$') else {
        return true;
    };
    if let Some(inner) = reference.strip_prefix('{') {
        let inner = inner.split('}').next().unwrap_or_default();
        let rest = inner.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        let default = rest.strip_prefix(':').unwrap_or(rest);
        return default.starts_with(['-', '=']) && is_secret_value(&default[1..]);
    }
    // `$1`, `$name` and `$(command)` are references; `$$x` and `$2y$10$...` are not.
    let name = reference.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let positional = reference.starts_with(|c: char| c.is_ascii_digit());
    let length = reference.len() - name.len();
    !(reference.starts_with('(') || (length > 0 && !positional) || (positional && length == 1))
}

fn find(line: &str) -> Option<Finding> {
    let leading = line.len() - line.trim_start_matches([' ', '\t']).len();
    let at = |start, indent| Some(Finding { start, indent });
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
        return at(line.find("-----BEGIN")?, leading);
    }
    let mut best: Option<Finding> = None;
    let mut keep = |start: usize, indent: usize| {
        if best.as_ref().is_none_or(|b| start < b.start) {
            best = Some(Finding { start, indent });
        }
    };
    // https://user:password@host
    for (i, _) in line.match_indices("://") {
        let rest = &line[i + 3..];
        let end = rest.find(['/', ' ', '"', '\'', '\t']).unwrap_or(rest.len());
        if let Some((login, _)) = rest[..end].rsplit_once('@')
            && let Some((_, password)) = login.split_once(':')
            && is_secret_value(password)
        {
            keep(i + 3, leading);
        }
    }
    let mut from = 0;
    while let Some(offset) = line[from..].find(is_name_char) {
        let start = from + offset;
        let length = line[start..]
            .find(|c| !is_name_char(c))
            .unwrap_or(line.len() - start);
        let end = start + length;
        from = end;
        let name = &line[start..end];
        let known = |t: &&str| {
            name.find(*t)
                .is_some_and(|i| name.len() - i >= t.len() + 16)
        };
        if TOKENS.iter().any(|t| known(&t)) {
            keep(start, leading);
        }
        let rest = &line[end..];
        if matches!(name, "-u" | "--user") || name.eq_ignore_ascii_case("bearer") {
            let value = rest.trim_start_matches([' ', '"', '\'', ',', '=']);
            let secret = match value.split_once(':') {
                _ if name.eq_ignore_ascii_case("bearer") => Some(value),
                Some((user, password)) if !user.contains(' ') => Some(password),
                _ => None,
            };
            if value.len() < rest.len() && secret.is_some_and(is_secret_value) {
                keep(line.len() - value.len(), leading);
            }
            continue;
        }
        if !is_secret_name(name) && !name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        let before = &line[..start];
        let after = rest.trim_start_matches(['"', '\'']);
        let value = if name.starts_with('-') {
            let value = after.trim_start_matches([' ', ',', '=', '"', '\'', '\t']);
            (value.len() < rest.len()).then_some(value)
        } else if before.ends_with('$') {
            None
        } else if before.ends_with("${") {
            let default = after.strip_prefix(':').unwrap_or(after);
            default.strip_prefix(['-', '='])
        } else {
            after.trim_start().strip_prefix([':', '='])
        };
        // `Authorization: Bearer $TOKEN`
        let value = value.map(|v| {
            let v = v.trim_start();
            let scheme = ["Bearer ", "Basic ", "token "];
            scheme.iter().find_map(|s| v.strip_prefix(s)).unwrap_or(v)
        });
        if let Some(value) = value.filter(|v| is_secret_value(v)) {
            let shown = value.trim_start();
            let map = after.trim_start().starts_with(':');
            keep(line.len() - shown.len(), if map { start } else { leading });
        }
    }
    best
}

/// `KEY:` or `KEY: |` where the value follows on the next lines. Returns the key's column.
fn value_below(line: &str) -> Option<usize> {
    let trimmed = line.trim_start_matches([' ', '\t', '-']);
    let (key, value) = trimmed.split_once(':')?;
    let key = key.trim().trim_matches(['"', '\'']);
    let value = value.split('#').next().unwrap_or_default().trim();
    let opens = value.is_empty() || value.starts_with(['|', '>']);
    (opens && key != "secrets" && key.chars().all(is_name_char) && is_secret_name(key))
        .then(|| line.len() - trimmed.len())
}

/// Numbers of the lines that seem to contain a secret, counted from 1.
pub fn lines(text: &str) -> Vec<usize> {
    let found = |(i, line)| find(line).map(|_| i + 1);
    text.lines().enumerate().filter_map(found).collect()
}

/// A YAML file with the values that look like secrets replaced.
pub fn mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Deeper lines than this continue a masked value.
    let mut inside: Option<usize> = None;
    let mut pem = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        let blank = line.trim().is_empty();
        if pem || inside.is_some_and(|i| indent > i && !blank) {
            pem &= !line.contains("-----END");
            out.push_str(&line[..indent]);
            out.push_str(MASK);
        } else if blank {
            out.push_str(line);
        } else {
            inside = value_below(line);
            match find(line) {
                Some(f) => {
                    inside = Some(f.indent);
                    pem = line.contains("-----BEGIN") && !line.contains("-----END");
                    out.push_str(&line[..f.start]);
                    out.push_str(MASK);
                }
                None => out.push_str(line),
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_in_scripts() {
        for line in [
            "PASSWORD=hunter2",
            "export DB_PASS='x y'",
            "curl -H \"Authorization: Bearer abcdef\" https://example.com",
            "curl -u admin:hunter2 https://example.com",
            "mysql --password hunter2",
            "mysql --password=hunter2",
            "git clone https://me:abc@example.com/x",
            "echo ghp_0123456789abcdef0123",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "API_KEY=${1:-abc}",
            "x=${API_KEY:-abc}",
            "HASH_PASSWORD='$2y$10$abc'",
        ] {
            assert_eq!(lines(line), [1], "{line}");
        }
        for line in [
            "echo hello",
            "cd \"$PWD\" && PWD=/tmp",
            "PASSWORD=$1",
            "PASSWORD=\"$(cat /root/pw)\"",
            "curl -H \"Authorization: Bearer $TOKEN\" https://example.com",
            "curl -u \"$user:$password\" https://example.com",
            "curl https://example.com/a:b@c",
            "PASSWORD=",
            "ALLOW_EMPTY_PASSWORD=yes",
            ": \"${TOKEN:?missing}\"",
            "for key in a b; do echo \"$key: 1\"; done",
            "sha256sum -c sums",
        ] {
            assert!(lines(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn masked_compose_file() {
        let shown = mask(
            "services:
  db:
    image: postgres:17
    command: [\"redis-server\", \"--requirepass\", \"hunter1\"]
    environment:
      POSTGRES_PASSWORD: hunter2
      POSTGRES_USER: app
      API_KEY: |
        hunter3
        hunter4
      URL: postgres://app:hunter5@db/app
      FROM_ENV: ${DB_PASSWORD}
      TWO_LINES_TOKEN: \"hunter6
        hunter7\"
    secrets:
      - db_login
  web:
    environment:
      - SECRET_KEY=hunter8
      - TZ=Asia/Taipei
configs:
  key:
    content: |
      -----BEGIN PRIVATE KEY-----
      hunter9
      -----END PRIVATE KEY-----
  other:
    file: ./a
",
        );
        assert!(!shown.contains("hunter"), "{shown}");
        for kept in [
            "image: postgres:17",
            "POSTGRES_PASSWORD: ***",
            "POSTGRES_USER: app",
            "FROM_ENV: ${DB_PASSWORD}",
            "- db_login",
            "- SECRET_KEY=***",
            "TZ=Asia/Taipei",
            "file: ./a",
        ] {
            assert!(shown.contains(kept), "{kept} in {shown}");
        }
    }
}
