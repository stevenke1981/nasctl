//! Finds the bind mounts of a compose file.
//!
//! Not a YAML parser: it knows the usual ways to write `volumes:` below a service. What it
//! misses is only missed as a hint, because Docker checks the folders again during the build.

/// Where a bind mount points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mount {
    /// File Station path of something inside the project folder.
    Inside(String),
    /// File Station path in another place.
    Elsewhere(String),
    /// Cannot be looked up: a system path, or one with variables.
    Unknown(String),
}

fn unquote(text: &str) -> &str {
    let t = text.trim();
    for q in ['"', '\''] {
        if let Some(inner) = t.strip_prefix(q) {
            return inner.split(q).next().unwrap_or_default();
        }
    }
    t.split(" #").next().unwrap_or_default().trim()
}

/// `SOURCE:TARGET[:MODE]` -> SOURCE, unless it is a named or an anonymous volume.
fn short_source(item: &str) -> Option<String> {
    let item = unquote(item);
    // `${DATA:-./data}:/data` has a colon inside the variable.
    let mut depth = 0;
    let mut end = None;
    for (i, c) in item.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ':' if depth <= 0 => {
                end = Some(i);
                break;
            }
            _ => {}
        }
    }
    let source = &item[..end?];
    source
        .starts_with(['/', '.', '~', '$'])
        .then(|| source.to_string())
}

/// Adds the source of a long-form mount if it is a bind mount, and forgets the mount.
fn close(item: &mut Vec<(String, String)>, found: &mut Vec<String>) {
    let get = |key: &str| item.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    if get("type").as_deref() == Some("bind") {
        found.extend(get("source").or_else(|| get("src")));
    }
    item.clear();
}

/// Sources of all bind mounts, as written.
pub fn sources(yaml: &str) -> Vec<String> {
    let mut found: Vec<String> = vec![];
    // Column of the `volumes:` key the current line may belong to.
    let mut inside: Option<usize> = None;
    let mut item: Vec<(String, String)> = vec![];
    for line in yaml.lines() {
        let body = line.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if let Some(column) = inside {
            let dash = body.strip_prefix("- ");
            if indent > column || (indent == column && dash.is_some()) {
                if dash.is_some() {
                    close(&mut item, &mut found);
                }
                let part = dash.unwrap_or(body).trim();
                let quoted = part.starts_with(['"', '\'']);
                match part.split_once(": ").filter(|_| !quoted) {
                    Some((k, v)) => item.push((k.trim().into(), unquote(v).into())),
                    None => found.extend(short_source(part)),
                }
                continue;
            }
            close(&mut item, &mut found);
            inside = None;
        }
        // At column 0 the key declares named volumes.
        if let Some(value) = body.strip_prefix("volumes:").filter(|_| indent > 0) {
            let value = value.trim();
            if let Some(list) = value.strip_prefix('[') {
                let list = list.split(']').next().unwrap_or_default();
                found.extend(list.split(',').filter_map(short_source));
            } else if value.is_empty() || value.starts_with('#') {
                inside = Some(indent);
            }
        }
    }
    close(&mut item, &mut found);
    found.sort();
    found.dedup();
    found
}

/// Resolves a source against the project folder, given as a path on the NAS's file system
/// (`/volume1/docker/app`) and as a File Station path (`/docker/app`). `None`: the folder itself.
pub fn resolve(source: &str, real: &str, share: &str) -> Option<Mount> {
    let unknown = || Some(Mount::Unknown(source.to_string()));
    if source.contains('$') || source.starts_with('~') || !real.starts_with('/') {
        return unknown();
    }
    let mut parts: Vec<&str> = if source.starts_with('/') {
        vec![]
    } else {
        real.split('/').filter(|p| !p.is_empty()).collect()
    };
    for part in source.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let path = format!("/{}", parts.join("/"));
    let real = real.trim_end_matches('/');
    let share = share.trim_end_matches('/');
    if path == real {
        return None;
    }
    if let Some(rest) = path.strip_prefix(real).filter(|r| r.starts_with('/')) {
        return Some(Mount::Inside(format!("{share}{rest}")));
    }
    let on_volume = parts
        .first()
        .and_then(|p| p.strip_prefix("volume"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    // `/volume1/@docker/...` and the like are not visible to File Station.
    if on_volume && parts.len() > 1 && !parts[1].starts_with('@') {
        return Some(Mount::Elsewhere(format!("/{}", parts[1..].join("/"))));
    }
    unknown()
}

/// Whether a missing mount is probably meant to be a file: a folder in its place would be wrong.
pub fn looks_like_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    // `app.d` and `conf.d` are folders by convention.
    name.rfind('.')
        .is_some_and(|i| i > 0 && i + 1 < name.len() && &name[i..] != ".d")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_spellings_of_a_bind_mount() {
        let yaml = r#"
services:
  web:
    volumes:
      - ./data:/data   # comment
      - "./with space:/x:ro"
      - named:/y
      - /anonymous
      - ${DIR:-./z}:/z
      # - ./off:/off
      - type: bind
        source: ../up
        target: /up
      - type: volume
        source: other
        target: /o
    ports:
      - ./no:1
  db:
    volumes:
    - /volume1/db:/db
    environment: {A: b}
  flow:
    volumes: ["./f1:/1", './f2:/2']
volumes:
  named:
"#;
        let expected = [
            "${DIR:-./z}",
            "../up",
            "./data",
            "./f1",
            "./f2",
            "./with space",
            "/volume1/db",
        ];
        assert_eq!(sources(yaml), expected);
        assert!(sources("").is_empty());
    }

    #[test]
    fn only_what_stays_in_the_project_folder_is_inside() {
        let at = |s: &str| resolve(s, "/volume1/docker/app", "/docker/app");
        let inside = |s: &str| Some(Mount::Inside(s.into()));
        let elsewhere = |s: &str| Some(Mount::Elsewhere(s.into()));
        assert_eq!(at("./a/../b/"), inside("/docker/app/b"));
        assert_eq!(at("/volume1/docker/app/c"), inside("/docker/app/c"));
        assert_eq!(at("."), None);
        assert_eq!(at("../app2/x"), elsewhere("/docker/app2/x"));
        assert_eq!(at("./x/../../other"), elsewhere("/docker/other"));
        assert_eq!(at("/volume1/docker/app2"), elsewhere("/docker/app2"));
        for s in [
            "/etc/localtime",
            "/var/run/docker.sock",
            "/volume1/@docker/x",
            "/volume1",
            "/volumes/a",
            "~/x",
            "$X/y",
        ] {
            assert_eq!(at(s), Some(Mount::Unknown(s.into())), "{s}");
        }
        assert!(matches!(resolve("./a", "", "/d"), Some(Mount::Unknown(_))));
    }

    #[test]
    fn files_are_not_created_as_folders() {
        for f in ["/a/nginx.conf", "/a/.env.local"] {
            assert!(looks_like_file(f), "{f}");
        }
        for f in ["/a/data", "/a/.config", "/a/conf.d"] {
            assert!(!looks_like_file(f), "{f}");
        }
    }
}
