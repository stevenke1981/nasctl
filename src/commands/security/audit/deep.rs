//! `incident --deep`: one script that looks, as root and without changing anything, at places
//! the Web API does not show.
use super::{Item, Status};
use crate::commands::security::process::{self, DROPPER, FILES, Reason};
use crate::commands::security::reply::{self, PRELUDE, PROCESSES, Reply, Section};
use crate::config::Incident;
use crate::context::Ctx;
use crate::root::RootJob;

/// The markers are put together at run time, so that a log that records this script does not
/// look like an attack afterwards.
const CHECKS: &str = r#"begin cronfiles 300
for c in /etc/crontab /etc/cron.d/* /etc/cron.d/.[!.]* /var/spool/cron/* /var/spool/cron/crontabs/*; do
  if [ -f "$c" ]; then row "$c"; fi
done
end
begin cron 400
for c in /etc/crontab /etc/cron.d/* /etc/cron.d/.[!.]* /var/spool/cron/* /var/spool/cron/crontabs/*; do
  [ -f "$c" ] || continue
  while IFS= read -r l || [ -n "$l" ]; do
    case $l in ''|'#'*) continue ;; esac
    row "$c" "$l"
  done < "$c"
done
end
begin files 100
for p in /bin/libgld /bin/qnetd /bin/l0ck.enc /usr/bin/libgld /usr/bin/qnetd /usr/bin/l0ck.enc \
  /var/log/*.L0CK3D /var/log/*.LOCK3D; do
  if [ -e "$p" ] || [ -L "$p" ]; then row "$p"; fi
done
for d in "" /root /bin /sbin /usr/bin /usr/sbin /usr/local/bin /etc /etc/cron.d /run /tmp /var/tmp /dev/shm /volume*/@tmp; do
  for p in "$d"/xdy5* "$d"/.xdy5*; do
    if [ -e "$p" ] || [ -L "$p" ]; then row "$p"; fi
  done
done
end
begin accounts 600
while IFS=: read -r n x u g c h s || [ -n "$n" ]; do row "$n" "$u" "$s"; done < /etc/passwd
end
begin keys 200
for h in /root $(cut -d: -f6 /etc/passwd | sort -u); do
  for k in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -s "$k" ] || continue
    row "$k" "$(grep -a -c -v -e '^[[:space:]]*$' -e '^#' "$k")"
  done
done
end
begin injection 60
m1=PLUGIN_VALUE; m1="${m1}_END"; m2=LD_PRELOAD; m2="${m2}="; m3=LD_DEBUG; m3="${m3}_OUTPUT"
for l in /var/log/synoplugin.log* /var/log/synoscgi.log* /var/log/auth.log*; do
  [ -f "$l" ] || continue
  case $l in *.xz) read_log="xz -dc" ;; *.gz) read_log="gzip -dc" ;; *) read_log=cat ;; esac
  found=$($read_log "$l" | grep -a -F -e "$m1" -e "$m2" -e "$m3" | head -n 1)
  if [ -n "$found" ]; then row "$l" "$found"; else row "$l" ""; fi
done
end
"#;

pub fn job() -> RootJob {
    RootJob {
        label: "audit".into(),
        script: format!("{PRELUDE}{PROCESSES}WANT=\"\"\n{CHECKS}{}", process::LIST),
        timeout_secs: 300,
    }
}

/// What the Web API already said about accounts.
pub struct Known<'a> {
    /// Accounts in DSM's own list; `None` when it could not be read.
    pub dsm_users: Option<&'a [String]>,
    /// The account of this session.
    pub account: &'a str,
}

pub fn run(ctx: &Ctx, known: &Known) -> Vec<Item> {
    match ctx.root.run(&*ctx.dsm, &ctx.config, &job()) {
        Ok(out) => {
            let mut items = judge(&reply::parse(&out.output), &ctx.config.incident, known);
            if out.exit != 0 {
                for i in items.iter_mut().filter(|i| i.status == Status::Skip) {
                    i.found += &format!(" (the script ended with status {})", out.exit);
                }
            }
            items
        }
        Err(e) => vec![Item::skip("deep", e)],
    }
}

pub fn judge(reply: &Reply, config: &Incident, known: &Known) -> Vec<Item> {
    let cron = cron(reply, config);
    let files = simple(reply, "files", "deep-files", "malware files", |r| {
        Some(r.first()?.text.clone())
    });
    let processes = processes(reply);
    let worked = [&cron, &files, &processes]
        .iter()
        .any(|i| i.status == Status::Fail);
    let complete = [&cron, &files, &processes]
        .iter()
        .all(|i| i.status != Status::Skip);
    let injection = injection(reply, worked, complete);
    vec![
        cron,
        files,
        accounts(reply, config, known),
        keys(reply),
        processes,
        injection,
    ]
}

const CLEAN_UP: &str = "treat the NAS as compromised: run `nasctl incident contain` if files are \
                        being encrypted, then follow docs/incident.md";

/// One finding per row for which `find` returns something.
fn simple(
    reply: &Reply,
    section: &str,
    id: &str,
    what: &str,
    find: impl Fn(&[reply::Field]) -> Option<String>,
) -> Item {
    let s = match reply.section(section) {
        Ok(s) => s,
        Err(e) => return Item::skip(id, e),
    };
    let found: Vec<String> = s.rows.iter().filter_map(|r| find(r)).collect();
    conclude(id, what, &found, s)
}

const MORE: &str = "there is more than the script can report";

fn conclude(id: &str, what: &str, found: &[String], s: &Section) -> Item {
    if !found.is_empty() {
        let more = if s.truncated {
            format!("; {MORE}")
        } else {
            String::new()
        };
        Item::fail(id, format!("{what}: {}{more}", found.join("; ")), CLEAN_UP)
    } else if s.truncated {
        Item::skip(id, MORE)
    } else {
        Item::pass(id, format!("no {what}"))
    }
}

fn cron(reply: &Reply, config: &Incident) -> Item {
    const ID: &str = "deep-cron";
    const WHAT: &str = "cron entries that fetch or run hidden code";
    let (names, lines) = match (reply.section("cronfiles"), reply.section("cron")) {
        (Ok(n), Ok(l)) => (n, l),
        (Err(e), _) | (_, Err(e)) => return Item::skip(ID, e),
    };
    let mut found: Vec<String> = names
        .rows
        .iter()
        .filter_map(|r| r.first())
        .filter(|f| {
            f.text
                .strip_prefix("/etc/cron.d/")
                .is_some_and(|n| n.starts_with("synot"))
        })
        .map(|f| format!("{} (a name the attack uses)", f.text))
        .collect();
    for r in &lines.rows {
        let [file, line] = r.as_slice() else {
            return Item::skip(ID, "the report about cron has an unexpected form");
        };
        // The end of an overlong line cannot be judged, and padding is a way to hide it.
        if line.cut || fetches_and_runs(&line.text) || names_malware(&line.text, config) {
            found.push(format!("{}: {}", file.text, line.text.trim()));
        }
    }
    let both = Section {
        rows: vec![],
        truncated: names.truncated || lines.truncated,
    };
    conclude(ID, WHAT, &found, &both)
}

/// Code that is hidden (`base64 -d`) or downloaded and then run.
fn fetches_and_runs(line: &str) -> bool {
    let l = line.to_lowercase();
    if l.contains("base64 -d") || l.contains("base64 --decode") || l.contains("/dev/tcp/") {
        return true;
    }
    let words: Vec<&str> = l
        .split(|c: char| c.is_whitespace() || "|;&()`\"'$<>".contains(c))
        .filter(|w| !w.is_empty())
        .map(|w| w.rsplit('/').next().unwrap_or(w))
        .collect();
    let Some(fetch) = words.iter().position(|w| matches!(*w, "curl" | "wget")) else {
        return false;
    };
    let shell = |w: &str| matches!(w, "sh" | "bash" | "ash" | "dash" | "source" | "eval");
    let script = |w: &str| w.starts_with("python") || matches!(w, "perl" | "php" | "chmod");
    // `wget -O- X | sh`, `curl -o f X; chmod +x f`, `sh -c "$(curl X)"`
    words[fetch..].iter().any(|w| shell(w) || script(w))
        || (words[..fetch].iter().any(|w| shell(w))
            && (l.contains("$(") || l.contains('`') || l.contains("<(")))
}

fn names_malware(line: &str, config: &Incident) -> bool {
    FILES.iter().any(|f| line.contains(f))
        || line.contains(DROPPER)
        || config
            .ioc_strings
            .iter()
            .chain(&config.ioc_ips)
            .any(|s| !s.is_empty() && line.contains(s.as_str()))
}

fn accounts(reply: &Reply, config: &Incident, known: &Known) -> Item {
    const ID: &str = "deep-accounts";
    let s = match reply.section("accounts") {
        Ok(s) => s,
        Err(e) => return Item::skip(ID, e),
    };
    let has = |list: &[String], n: &str| list.iter().any(|u| u.eq_ignore_ascii_case(n));
    let (mut root, mut unknown) = (Vec::new(), Vec::new());
    for r in &s.rows {
        let [name, uid, shell] = r.as_slice() else {
            return Item::skip(ID, "the report about accounts has an unexpected form");
        };
        let n = name.text.as_str();
        // The system reads a missing or odd number as 0.
        let uid: u64 = uid.text.trim().parse().unwrap_or(0);
        if uid == 0 {
            if n != "root" && !n.is_empty() {
                root.push(n.to_string());
            }
            continue;
        }
        let expected = has(&config.allowed_users, n)
            || (!known.account.is_empty() && n.eq_ignore_ascii_case(known.account))
            || matches!(n, "admin" | "guest");
        if uid < 1024 || expected {
            continue;
        }
        // Every package has an account of its own, without a shell and not in DSM's list.
        let no_login = ["nologin", "false"].iter().any(|e| shell.text.ends_with(e));
        let listed = known.dsm_users.is_none_or(|u| has(u, n));
        if listed || !no_login {
            unknown.push(n.to_string());
        }
    }
    if !root.is_empty() {
        return Item::fail(
            ID,
            format!(
                "accounts with root rights besides root: {}",
                root.join(", ")
            ),
            CLEAN_UP,
        );
    }
    if s.truncated {
        return Item::skip(ID, "there are more accounts than the script can report");
    }
    if !unknown.is_empty() {
        return Item::warn(
            ID,
            format!(
                "accounts that are not in incident.allowed_users: {}",
                unknown.join(", ")
            ),
            "check each one; add the ones you know to incident.allowed_users and delete the others",
        );
    }
    Item::pass(ID, "only root has root rights, and every account is known")
}

fn keys(reply: &Reply) -> Item {
    const ID: &str = "deep-ssh-keys";
    let s = match reply.section("keys") {
        Ok(s) => s,
        Err(e) => return Item::skip(ID, e),
    };
    let found: Vec<String> = s
        .rows
        .iter()
        .filter(|r| r.get(1).is_none_or(|n| n.text != "0"))
        .filter_map(|r| Some(format!("{} ({} keys)", r.first()?.text, r.get(1)?.text)))
        .collect();
    if !found.is_empty() {
        Item::warn(
            ID,
            format!(
                "accounts that can sign in with an SSH key: {}",
                found.join("; ")
            ),
            "open these files and remove every key that is not yours",
        )
    } else if s.truncated || !s.rows.iter().all(|r| r.len() == 2) {
        Item::skip(ID, "the report about SSH keys cannot be used")
    } else {
        Item::pass(ID, "no SSH keys are installed")
    }
}

fn processes(reply: &Reply) -> Item {
    const ID: &str = "deep-processes";
    let s = match reply.section("processes") {
        Ok(s) => s,
        Err(e) => return Item::skip(ID, e),
    };
    let own: Vec<String> = match reply.section("self") {
        Ok(s) => s.rows.iter().flatten().map(|f| f.text.clone()).collect(),
        Err(e) => return Item::skip(ID, e),
    };
    let Some(list) = process::read(s) else {
        return Item::skip(ID, "the report about processes has an unexpected form");
    };
    let own = process::own(&list, &own);
    let suspicious: Vec<_> = list
        .iter()
        .filter(|p| !own.contains(&p.pid) && !p.reasons().is_empty())
        .collect();
    // A file server writing encrypted files means that a computer on the network encrypts, and
    // scheduled tasks run from temporary folders: serious, but not malware on the NAS.
    let (mild, bad): (Vec<_>, Vec<_>) = suspicious.into_iter().partition(|p| {
        let r = p.reasons();
        r == [Reason::TemporaryScript] || (p.is_synology() && r == [Reason::WritesEncryptedFiles])
    });
    let text = |l: &[&process::Process]| l.iter().map(|p| p.describe()).collect::<Vec<_>>();
    if bad.is_empty() && !mild.is_empty() {
        let found = format!("processes to look at: {}", text(&mild).join("; "));
        if s.truncated {
            return Item::skip(ID, format!("{MORE}. Among those it did report are {found}"));
        }
        return Item::warn(
            ID,
            found,
            "check what started them; if DSM's file service writes encrypted files, disconnect \
             the computer that is connected to it",
        );
    }
    conclude(ID, "suspicious processes", &text(&bad), s)
}

fn injection(reply: &Reply, worked: bool, complete: bool) -> Item {
    const ID: &str = "deep-injection";
    let s = match reply.section("injection") {
        Ok(s) => s,
        Err(e) => return Item::skip(ID, e),
    };
    let found: Vec<String> = s
        .rows
        .iter()
        .filter(|r| r.get(1).is_none_or(|f| !f.text.is_empty()))
        .filter_map(|r| Some(format!("{}: {}", r.first()?.text, r.get(1)?.text)))
        .collect();
    if found.is_empty() {
        return if s.truncated || s.rows.is_empty() {
            Item::skip(ID, "not all system logs could be read")
        } else {
            Item::pass(ID, "no traces of CVE-2024-10441 in the system logs")
        };
    }
    let what = format!("attempts to exploit CVE-2024-10441: {}", found.join("; "));
    if worked {
        Item::fail(
            ID,
            format!("{what}. Malware was found too, so one probably worked"),
            CLEAN_UP,
        )
    } else if complete {
        Item::warn(
            ID,
            format!("{what}. None of the known traces of a successful attack was found"),
            "update DSM and take it off the internet",
        )
    } else {
        Item::warn(
            ID,
            format!("{what}. Whether one worked cannot be told, because a check above was skipped"),
            "update DSM, take it off the internet and run the audit again",
        )
    }
}

#[cfg(test)]
mod tests;
