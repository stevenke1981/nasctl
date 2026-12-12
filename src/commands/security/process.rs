//! Which processes belong to the attack: shared by the deep audit and `incident contain`.
use super::reply::{Field, Section};
use serde::Serialize;

/// Names and files of the campaign as reported by victims; see docs/incident.md.
pub const FILES: [&str; 3] = ["libgld", "qnetd", "l0ck.enc"];
pub const DROPPER: &str = "xdy5";

/// Emits every process that could matter; [`Process::reasons`] decides. `$WANT` lists process
/// ids to report in any case. Needs the functions of `reply`.
pub const LIST: &str = r#"ancestors
begin self 100; for p in $SELF; do row "$p"; done; end
begin boot 1; row "$(cat /proc/sys/kernel/random/boot_id)"; end
begin processes 300
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  pstat "$p" || continue
  exe=$(readlink "$d/exe"); comm=$(cat "$d/comm"); args=$(head -c 2000 "$d/cmdline" | tr '\0' '\n')
  files=0; sample=""
  if ls -l "$d/fd" | grep -a -i -q -e '\.l0ck3d' -e '\.lock3d' -e 'read-me3\.txt'; then
    for l in "$d"/fd/*; do
      t=$(readlink "$l") || continue
      case $t in *.L0CK3D|*.LOCK3D|*/read-me3.txt|*.L0CK3D\ \(deleted\)|*.LOCK3D\ \(deleted\)|*/read-me3.txt\ \(deleted\)) ;; *) continue ;; esac
      m=$(grep -a '^flags:' "$d/fdinfo/${l##*/}")
      case $m in *[123567]) files=$((files+1)); sample=$t ;; esac
    done
  fi
  keep=no
  if [ $files -gt 0 ]; then keep=yes; fi
  case " $WANT " in *" $p "*) keep=yes ;; esac
  case "$exe/$comm/$args" in *libgld*|*qnetd*|*l0ck.enc*|*xdy5*) keep=yes ;; esac
  case "
$exe
$args" in *"
/tmp/"*|*"
/var/tmp/"*|*"
/dev/shm/"*|*/@tmp/*) keep=yes ;; esac
  if [ $keep = yes ]; then row "$p" "$START" "$PARENT" "$STATE" "${exe% (deleted)}" "$comm" "$args" "$files" "$sample"; fi
done
end
"#;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Process {
    pub pid: u32,
    /// Field 22 of /proc/PID/stat: together with the process id it names one process for good.
    pub start: u64,
    pub parent: u32,
    pub state: String,
    pub exe: String,
    /// The program path as the script encodes it.
    #[serde(skip)]
    pub exe_raw: String,
    pub name: String,
    pub args: Vec<String>,
    /// Encrypted files or ransom notes it has open for writing.
    pub open_files: u64,
    pub sample: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    KnownName,
    TemporaryFolder,
    /// An interpreter that runs a script from a temporary folder. Scheduled tasks do that too.
    TemporaryScript,
    WritesEncryptedFiles,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::KnownName => "has a name the malware uses",
            Reason::TemporaryFolder => "runs from a temporary folder",
            Reason::TemporaryScript => "runs a script from a temporary folder",
            Reason::WritesEncryptedFiles => "is writing encrypted files or the ransom note",
        }
    }
}

/// `None` when a row does not have the expected form: then the section is not trusted.
pub fn read(section: &Section) -> Option<Vec<Process>> {
    section.rows.iter().map(|r| process(r)).collect()
}

/// The script's own processes: `script` and its parents, and the subshells of those, which the
/// root runner uses to collect the output. A subshell has the command line of its parent; what
/// merely was started by the same parent is not ours.
pub fn own(all: &[Process], script: &[String]) -> Vec<u32> {
    let mut own: Vec<u32> = script.iter().filter_map(|p| p.parse().ok()).collect();
    // The list is not sorted by age, so it is gone through until nothing new turns up.
    loop {
        let more: Vec<u32> = all
            .iter()
            .filter(|p| !own.contains(&p.pid) && own.contains(&p.parent))
            .filter(|p| {
                all.iter()
                    .any(|q| q.pid == p.parent && q.exe == p.exe && q.args == p.args)
            })
            .map(|p| p.pid)
            .collect();
        if more.is_empty() {
            return own;
        }
        own.extend(more);
    }
}

fn process(r: &[Field]) -> Option<Process> {
    let [pid, start, parent, state, exe, name, args, files, sample] = r else {
        return None;
    };
    Some(Process {
        pid: pid.text.parse().ok()?,
        start: start.text.parse().ok()?,
        parent: parent.text.parse().ok()?,
        state: state.text.clone(),
        exe: exe.text.clone(),
        exe_raw: exe.raw.clone(),
        name: name.text.clone(),
        args: args.text.lines().map(str::to_string).collect(),
        open_files: files.text.parse().ok()?,
        sample: sample.text.clone(),
    })
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

pub fn bad_name(path: &str) -> bool {
    let name = base(path);
    FILES.contains(&name) || name.trim_start_matches('.').starts_with(DROPPER)
}

pub fn temporary(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|t| path.starts_with(t))
        || (path.starts_with("/volume") && path.split('/').nth(2) == Some("@tmp"))
}

impl Process {
    /// Kernel threads have no program file.
    pub fn is_kernel(&self) -> bool {
        self.exe.is_empty()
    }
    /// DSM and its packages. File services among them write encrypted files when another
    /// computer on the network is the one that encrypts.
    pub fn is_synology(&self) -> bool {
        const SERVERS: [&str; 8] = [
            "smbd",
            "afpd",
            "rsync",
            "sshd",
            "sftp-server",
            "nginx",
            "ftpd",
            "btrfs",
        ];
        let e = &self.exe;
        let under = |p: &str| e.starts_with(p);
        under("/usr/syno/")
            || under("/usr/local/packages/")
            || under("/var/packages/")
            || (under("/volume") && e.split('/').nth(2) == Some("@appstore"))
            || ((under("/usr/") || under("/bin/") || under("/sbin/")) && SERVERS.contains(&base(e)))
    }
    pub fn reasons(&self) -> Vec<Reason> {
        let mut out = Vec::new();
        let script = self.script();
        if bad_name(&self.exe)
            || FILES.contains(&self.name.as_str())
            || script.is_some_and(bad_name)
        {
            out.push(Reason::KnownName);
        }
        if temporary(&self.exe) {
            out.push(Reason::TemporaryFolder);
        } else if script.is_some_and(temporary) {
            out.push(Reason::TemporaryScript);
        }
        if self.open_files > 0 {
            out.push(Reason::WritesEncryptedFiles);
        }
        out
    }
    /// The script an interpreter was started with. Other arguments that merely mention a file
    /// (`less /tmp/x`) do not count.
    fn script(&self) -> Option<&str> {
        let shell = ["sh", "bash", "ash", "dash", "busybox", "perl", "php"];
        let name = base(&self.exe);
        if !shell.contains(&name) && !name.starts_with("python") {
            return None;
        }
        self.args
            .iter()
            .skip(1)
            .find(|a| !a.starts_with('-'))
            .map(String::as_str)
            .filter(|a| a.contains('/') || bad_name(a))
    }
    pub fn describe(&self) -> String {
        let why: Vec<_> = self.reasons().iter().map(|r| r.text()).collect();
        let exe = if self.exe.is_empty() { "?" } else { &self.exe };
        format!("{} {exe} ({})", self.pid, why.join(", "))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn process(pid: u32, exe: &str) -> Process {
        Process {
            pid,
            start: 1000 + u64::from(pid),
            parent: 1,
            state: "R".into(),
            exe: exe.into(),
            exe_raw: exe.bytes().map(|b| format!("{b:02x}")).collect(),
            name: base(exe).into(),
            args: vec![exe.into()],
            open_files: 0,
            sample: String::new(),
        }
    }

    #[test]
    fn reasons() {
        use Reason::*;
        assert_eq!(process(9, "/usr/bin/libgld").reasons(), [KnownName]);
        assert_eq!(
            process(9, "/tmp/.xdy5x").reasons(),
            [KnownName, TemporaryFolder]
        );
        assert_eq!(process(9, "/volume1/@tmp/x").reasons(), [TemporaryFolder]);
        assert!(process(9, "/usr/bin/vim").reasons().is_empty());
        let mut p = process(9, "/bin/less");
        p.args = vec!["less".into(), "/tmp/libgld".into()];
        assert!(p.reasons().is_empty());
        let mut p = process(9, "/bin/bash");
        p.args = vec!["sh".into(), "-x".into(), "/tmp/xdy5.sh".into()];
        assert_eq!(p.reasons(), [KnownName, TemporaryScript]);
        let mut p = process(9, "/opt/x");
        p.open_files = 1;
        assert_eq!(p.reasons(), [WritesEncryptedFiles]);
    }

    #[test]
    fn subshells_of_the_script_are_its_own() {
        let at = |pid, parent, args: &[&str]| Process {
            parent,
            args: args.iter().map(|a| a.to_string()).collect(),
            ..process(pid, "/bin/sh")
        };
        let task = ["sh", "/tmp/task"];
        let all = [
            at(73, 72, &task),
            at(72, 70, &task),
            at(70, 1, &task),
            at(74, 70, &["sh", "/tmp/other"]),
            at(75, 1, &task),
        ];
        let mut own = own(&all, &["77".into(), "70".into()]);
        own.sort();
        assert_eq!(own, [70, 72, 73, 77]);
    }

    #[test]
    fn synology_paths() {
        for p in [
            "/usr/syno/bin/synoscgi",
            "/volume1/@appstore/SMBService/usr/bin/smbd",
            "/usr/bin/smbd",
        ] {
            assert!(process(9, p).is_synology(), "{p}");
        }
        for p in [
            "/usr/bin/libgld",
            "/volume1/docs/@appstore/x",
            "/volume1/@appdata/x/y",
            "/tmp/smbd",
            "/opt/x",
        ] {
            assert!(!process(9, p).is_synology(), "{p}");
        }
        assert!(process(9, "").is_kernel());
    }
}
