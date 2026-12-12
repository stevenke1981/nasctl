//! The root script that changes an interface and takes the change back when it does not work.
use super::plan::Change;
use crate::root::quote;

/// Exit statuses of the script.
pub const REFUSED: i32 = 10;
pub const RESTORED: i32 = 20;
pub const NOT_RESTORED: i32 = 30;
/// More than the longest way through the script takes: it must never be stopped halfway.
pub const TIMEOUT_SECS: u64 = 420;

pub fn render(iface: &str, change: &Change) -> String {
    let (mode, ip, mask, prefix, gw, dns) = match change {
        Change::Static { net, gateway, dns } => (
            "static",
            net.addr().to_string(),
            net.netmask().to_string(),
            net.prefix_len().to_string(),
            gateway.to_string(),
            dns.to_string(),
        ),
        Change::Dhcp => (
            "dhcp",
            "".into(),
            "".into(),
            "".into(),
            "".into(),
            "".into(),
        ),
    };
    let set = |name: &str, value: &str| format!("{name}={}\n", quote(value));
    [
        set("root", ""),
        set("mode", mode),
        set("iface", iface),
        set("ip", &ip),
        set("mask", &mask),
        set("prefix", &prefix),
        set("gw", &gw),
        set("dns", &dns),
        BODY.to_string(),
    ]
    .concat()
}

/// `root` is only set by tests. The checks decide whether the change stays, not the exit status
/// of `synonet`, which nobody documents; it is only logged.
///
/// `good` wants the same answer three times in a row: right after the change the old address and
/// route can still be there. For DHCP the address is not known in advance.
const BODY: &str = r#"synonet=$root/usr/syno/sbin/synonet
etc=$root/etc/sysconfig
cfg=$etc/network-scripts/ifcfg-$iface
net=$etc/network
resolv=$root/etc/resolv.conf
say() { printf '%s\n' "$*"; }
save=
need_answer=1
refuse() {
  [ -n "$save" ] && rm -rf "$save"
  say "$* Nothing was changed."
  exit 10
}
# limit SECONDS COMMAND...: a hanging command must not keep us from restoring
limit() {
  t=$1
  shift
  "$@" </dev/null &
  p=$!
  ( sleep "$t"; kill -9 "$p" ) >/dev/null 2>&1 &
  w=$!
  wait "$p"
  r=$?
  kill "$w" 2>/dev/null
  return $r
}
set_net() {
  limit 30 "$synonet" "$@"
  say "synonet $*: status $?"
}
value() { sed -n "s/^[[:space:]]*$2=[\"']\{0,1\}\([^\"']*\).*/\1/p" "$1" | tail -n 1; }
address() { ip -4 addr show dev "$iface" | sed -n 's/.*inet \([0-9.]*\/[0-9]*\) .*/\1/p'; }
route() { ip -4 route show default | sed -n 's/^default via \([0-9.]*\) dev \([^ ]*\).*/\1 \2/p' | head -n 1; }
answers() { ping -c 1 -W 2 "$1" >/dev/null 2>&1; }
# look MODE ADDRESS ROUTE: whether the interface is as wanted
look() {
  a=$(address)
  case $1 in
    static) printf '%s\n' "$a" | grep -Fqx "$2" || return 1;;
    *) printf '%s\n' "$a" | grep -v '^169\.254\.' | grep -q . || return 1
       [ "$(value "$cfg" BOOTPROTO)" = dhcp ] || return 1;;
  esac
  now=$(route)
  if [ "$3" = any ]; then [ -n "$now" ] || return 1; else [ "$now" = "$3" ] || return 1; fi
  [ -z "$now" ] || [ -z "$need_answer" ] || answers "${now%% *}"
}
good() {
  left=20 hits=0
  while [ $left -gt 0 ]; do
    sleep 2
    if look "$@"; then hits=$((hits+1)); else hits=0; fi
    [ $hits -ge 3 ] && return 0
    left=$((left-1))
  done
  return 1
}
put_back() {
  cp -p "$save/$1" "$save/new" && mv -f "$save/new" "$2"
}
files_back() {
  put_back ifcfg "$cfg" && put_back network "$net"
}
restore() {
  trap '' HUP INT TERM
  say "$1 The previous setup is restored."
  need_answer=$old_answers
  files_back
  if [ "$old_mode" = dhcp ]; then
    set_net --dhcp "$iface"
  else
    set_net --manual "$iface" "$old_ip" "$old_mask"
  fi
  if [ -n "$old_gw" ] && { [ "$old_mode" != dhcp ] || [ "$old_dev" != "$iface" ]; }; then
    set_net --set_gateway "$old_gw"
  fi
  [ "$old_mode" != dhcp ] && [ -n "$old_dns" ] && set_net --set_dns "$old_dns"
  # synonet writes these files itself and may leave out what it does not know.
  files_back && kept=1 || kept=
  [ -f "$save/resolv" ] && cat "$save/resolv" >"$resolv"
  if [ -n "$kept" ] && good "$old_mode" "$old_addr" "$old_route"; then
    rm -rf "$save"
    say 'Restored.'
    exit 20
  fi
  say "NOT restored completely. The saved files are in $save."
  exit 30
}

for c in ip ping sed grep cp mv mktemp; do
  command -v $c >/dev/null 2>&1 || refuse "The NAS has no $c command."
done
[ -x "$synonet" ] || refuse 'The NAS has no synonet command.'
[ -f "$cfg" ] && [ -f "$net" ] || refuse "The settings of $iface are not where they are expected."
old_addr=$(address | head -n 1)
old_route=$(route)
old_gw=${old_route%% *}
old_dev=${old_route##* }
old_dns=$(sed -n 's/^nameserver[[:space:]]*\([0-9.]*\)[[:space:]]*$/\1/p' "$resolv" | head -n 1)
# A gateway that never answered a ping cannot show that the old setup is back.
old_answers=
[ -n "$old_gw" ] && answers "$old_gw" && old_answers=1
old_mode=$(value "$cfg" BOOTPROTO)
case $old_mode in
  dhcp) ;;
  static|none)
    old_mode=static
    old_ip=$(value "$cfg" IPADDR) old_mask=$(value "$cfg" NETMASK)
    [ -n "$old_ip" ] && [ -n "$old_mask" ] && [ "${old_addr%/*}" = "$old_ip" ] ||
      refuse "The present address of $iface does not match its settings.";;
  *) refuse "The present mode of $iface is not known.";;
esac
[ -n "$old_addr" ] || refuse "$iface has no address now, so a failure could not be told."
if [ "$mode" = static ] && ! address | grep -Fq "$ip/" && answers "$ip"; then
  refuse "$ip is already in use."
fi
save=$(mktemp -d "$etc/nasctl-net.XXXXXX") && cp -p "$cfg" "$save/ifcfg" &&
  cp -p "$net" "$save/network" || refuse 'The present settings could not be saved.'
[ -f "$resolv" ] && cp "$resolv" "$save/resolv"

trap 'restore "The script was stopped."' HUP INT TERM
if [ "$mode" = static ]; then
  set_net --manual "$iface" "$ip" "$mask"
  set_net --set_gateway "$gw"
  set_net --set_dns "$dns"
  good static "$ip/$prefix" "$gw $iface" || restore 'The new setup does not work.'
else
  set_net --dhcp "$iface"
  want=any
  [ -n "$old_route" ] || want=
  [ -z "$old_route" ] || [ "$old_dev" = "$iface" ] || want=$old_route
  good dhcp '' "$want" || restore 'The new setup does not work.'
fi
trap '' HUP INT TERM
rm -rf "$save"
say "Changed: $iface has $(address | head -n 1), default route $(route)."
exit 0
"#;
