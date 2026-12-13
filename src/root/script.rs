//! The shell script of the temporary task.
use super::quote;

/// More output than this is dropped.
pub const OUTPUT_LIMIT: usize = 1024 * 1024;
/// DSM refuses task scripts of about 5 KB and more.
#[cfg(test)]
pub const TASK_LIMIT: usize = 4800;
/// How long a result nobody fetched stays on the NAS.
pub const RESULT_LIFETIME_SECS: u64 = 300;

pub struct TaskScript<'a> {
    /// Staging folder on the NAS's file system.
    pub stage: &'a str,
    /// Name of the uploaded script inside it.
    pub upload: &'a str,
    /// Name of the folder for the result inside it.
    pub result_dir: &'a str,
    /// Account that may read the result.
    pub account: &'a str,
    pub sha256: &'a str,
    pub size: usize,
    /// First word of a genuine result.
    pub marker: &'a str,
    pub timeout_secs: u64,
}

impl TaskScript<'_> {
    pub fn render(&self) -> String {
        format!(
            "stage={}\nup={}\nrd={}\nwho={}\nsum={}\nsize={}\nmark={}\nsecs={}\nmax={}\nkeep={}\n{BODY}",
            quote(self.stage),
            quote(self.upload),
            quote(self.result_dir),
            quote(self.account),
            quote(self.sha256),
            self.size,
            quote(self.marker),
            self.timeout_secs,
            OUTPUT_LIMIT + 1,
            RESULT_LIFETIME_SECS,
        )
    }
}

/// Everybody who can write to the staging folder can rename and replace what is in it at any
/// moment, and root follows every symlink. Therefore:
/// - the shell changes into the staging folder once, checks where it is and uses relative names;
/// - the upload is copied first (bounded in size and time: it could have become a FIFO or
///   `/dev/zero`) and the copy in the root-only folder `$d` is checked and run;
/// - the result is written inside a folder that root made, entered and closed to everyone else,
///   and that is recognised by its inode later. The account gets it as the very last step.
///
/// The marker is only used by shell builtins, so that it never shows up in a process list.
///
/// The job runs in its own process group, so that the timeout also ends what it started. `sh` may
/// be bash, dash or ash: `setsid` where it exists, job control otherwise (dash and ash refuse job
/// control without a terminal, then only the job itself is stopped). `$d/rc` rather than `kill -0`
/// tells that the job ended, because a finished child stays a zombie until `wait`.
///
/// `dd` reads the output in pieces into a file of its own: a `dd` that reads nothing may truncate
/// its standard output to where it stands (the dd of uutils coreutils does), which would empty a
/// file it only appends to.
///
/// A process the job leaves behind can hold the output pipe open. The reader then lives on as
/// long as that process does, which spares it a SIGPIPE; it works relative to `$d`, so a folder
/// somebody creates later under the same name means nothing to it.
const BODY: &str = r#"exec >/dev/null 2>&1 </dev/null
umask 077
unset ENV BASH_ENV CDPATH IFS
PATH=/usr/syno/sbin:/usr/syno/bin:/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
d= ino= job= sid= to=/dev/null
cd -P "$stage" && [ "$(pwd -P)" = "$stage" ] || exit 0
stop() {
  [ -n "$job" ] || return
  g=$job
  [ -n "$sid" ] && [ -s "$d/pid" ] && g=$(cat "$d/pid")
  kill -TERM "-$g" || kill -TERM "$g"
  i=0
  while kill -0 "-$g" && [ $i -lt 5 ]; do sleep 1; i=$((i+1)); done
  kill -KILL "-$g" || kill -KILL "$g"
  job=
}
tidy() {
  stop
  rm -f "./$up"
  [ -n "$d" ] && rm -rf "$d"
  [ -n "$ino" ] && rm -rf "./$rd"
}
trap tidy EXIT
trap 'exit 0' HUP INT TERM
# limit SECONDS COMMAND...: output goes to $to
limit() {
  t=$1 r=
  shift
  rm -f "$d/rc" "$d/pid"
  if command -v setsid >/dev/null; then
    sid=1
    ( setsid /bin/sh -c 'echo $$ >"$0/pid"; exec "$@"' "$d" "$@"; echo $? >"$d/rc" ) >"$to" 2>&1 &
  else
    set -m
    ( "$@"; echo $? >"$d/rc" ) >"$to" 2>&1 &
  fi
  job=$!
  set +m
  while [ ! -s "$d/rc" ]; do
    if [ "$t" -le 0 ]; then stop; r=124; break; fi
    if ! kill -0 "$job"; then [ -s "$d/rc" ] || r=137; break; fi
    sleep 1
    t=$((t-1))
  done
  job=
  [ -n "$r" ] || r=$(cat "$d/rc")
  return "$r"
}
# deliver STATE EXIT: the first line says what follows
deliver() (
  cd -P "./$rd" && [ "$(pwd -P)" = "$stage/$rd" ] || exit 1
  [ "$(ls -di . | tr -dc 0-9)" = "$ino" ] || exit 1
  n=$(wc -c <"$d/out")
  { printf '%s %s %s %s\n' "$mark" "$1" "$2" "$((n))" && cat "$d/out"; } >result ||
    printf '%s lost %s 0\n' "$mark" "$2" >result || exit 1
  rm -rf "$d"
  chown "$uid" result .
)
finish() {
  deliver "$@" || exit 0
  i=0
  while [ -e "./$rd" ] && [ $i -lt "$keep" ]; do sleep 2; i=$((i+2)); done
  exit 0
}
refuse() { printf '%s\n' "$1" >"$d/out"; finish refused 0; }

uid=$(id -u "$who") || exit 0
case $uid in ''|*[!0-9]*) exit 0;; esac
d=$(mktemp -d /tmp/nasctl.XXXXXXXXXX) || exit 0
mkdir "./$rd" || exit 0
ino=$(
  cd -P "./$rd" && [ "$(pwd -P)" = "$stage/$rd" ] && [ -O . ] || exit
  synoacltool -del . >/dev/null
  chmod 700 . && [ -z "$(ls -A .)" ] && ls -di . | tr -dc 0-9
)
[ -n "$ino" ] || { rmdir "./$rd"; exit 0; }
[ -f "./$up" ] && [ ! -L "./$up" ] || refuse 'the uploaded script is missing or not a regular file'
limit 30 /bin/sh -c 'head -c "$1" <"$2" >"$3"' sh $((size+1)) "./$up" "$d/s"
rm -f "./$up"
have=$(sha256sum <"$d/s")
[ "${have%% *}" = "$sum" ] || refuse 'the uploaded script was changed by somebody'
mkfifo "$d/p" && : >"$d/out" || exit 0
(
  cd "$d" || exit
  n=0
  while [ $n -lt "$max" ]; do
    dd bs=65536 count=1 >part || break
    [ -s part ] || { : >eof; exit; }
    cat part >>out || break
    m=$(wc -c <out) || break
    n=$((m))
  done
  cat >/dev/null
  : >eof
) <"$d/p" &
to=$d/p
limit "$secs" /bin/sh -c 'cd / && umask 022 && exec /bin/sh "$0"' "$d/s"
rc=$?
i=0
while [ ! -e "$d/eof" ] && [ $i -lt 3 ]; do sleep 1; i=$((i+1)); done
finish ok "$rc"
"#;
