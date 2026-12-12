use super::*;
use crate::root::RootOutput;
use crate::testing::{FakeDsm, FakeRoot};
use std::process::Command as Process;
use std::sync::{Arc, Mutex};

const OLD_CFG: &str = "DEVICE=eth0\nBOOTPROTO=static\nIPADDR=192.0.2.5\nNETMASK=255.255.255.0\n\
                       SPECIAL=keep\n";

/// `synonet`, `ip` and `ping` that act on files: `addr`, `route` and `dead` (addresses that do
/// not answer).
const SYNONET: &str = r#"echo "$*" >>"$root/calls"
[ -e "$root/stuck" ] && exit 1
cfg=$root/etc/sysconfig/network-scripts/ifcfg-eth0
case $1 in
  --manual) echo "$3/24" >"$root/addr"
    printf 'DEVICE=eth0\nBOOTPROTO=static\nIPADDR=%s\nNETMASK=%s\n' "$3" "$4" >"$cfg";;
  --dhcp) echo 192.0.2.77/24 >"$root/addr"; printf 'DEVICE=eth0\nBOOTPROTO=dhcp\n' >"$cfg";;
  --set_gateway) echo "$2 eth0" >"$root/route"; echo "GATEWAY=$2" >"$root/etc/sysconfig/network";;
  --set_dns) echo "nameserver $2" >"$root/etc/resolv.conf";;
esac"#;
const IP: &str = r#"case "$*" in
  *addr*) echo "    inet $(cat "$root/addr") brd 192.0.2.255 scope global eth0";;
  *) read -r gw dev <"$root/route"; echo "default via $gw dev $dev  src 192.0.2.5";;
esac"#;
const PING: &str = r#"for a; do :; done
grep -Fqx "$a" "$root/alive""#;

struct FakeNas {
    folder: tempfile::TempDir,
}

impl FakeNas {
    fn new() -> Option<Self> {
        let folder = tempfile::tempdir().unwrap();
        let b = FakeNas { folder };
        for d in ["etc/sysconfig/network-scripts", "usr/syno/sbin", "bin"] {
            std::fs::create_dir_all(b.folder.path().join(d)).unwrap();
        }
        for (f, text) in [
            ("etc/sysconfig/network-scripts/ifcfg-eth0", OLD_CFG),
            ("etc/sysconfig/network", "GATEWAY=192.0.2.1\nHOSTNAME=x\n"),
            ("etc/resolv.conf", "# old\nnameserver 192.0.2.1\n"),
            ("addr", "192.0.2.5/24\n"),
            ("route", "192.0.2.1 eth0\n"),
            ("alive", "192.0.2.1\n192.0.2.2\n"),
        ] {
            b.write(f, text);
        }
        for (f, text) in [
            ("usr/syno/sbin/synonet", SYNONET),
            ("bin/ip", IP),
            ("bin/ping", PING),
        ] {
            b.write(f, &format!("#!/bin/sh\n{text}\n"));
        }
        Process::new("sh")
            .args(["-c", "chmod +x usr/syno/sbin/* bin/*"])
            .current_dir(b.folder.path())
            .status()
            .is_ok_and(|s| s.success())
            .then_some(b)
    }
    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.folder.path().join(file), text).unwrap();
    }
    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.folder.path().join(file)).unwrap()
    }
    fn run(&self, change: &Change) -> (i32, String) {
        let script = script::render("eth0", change)
            .replacen("root=''", "root=$PWD; export root; PATH=$PWD/bin:$PATH", 1)
            .replace("sleep 2", "sleep 0.1");
        let o = Process::new("sh")
            .args(["-c", &script])
            .current_dir(self.folder.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        (o.status.code().unwrap(), text)
    }
    /// Files as they were, and no saved copies left.
    fn assert_untouched(&self) {
        let cfg = "etc/sysconfig/network-scripts/ifcfg-eth0";
        assert_eq!(self.read(cfg), OLD_CFG);
        assert!(self.read("etc/sysconfig/network").contains("HOSTNAME=x"));
        assert!(self.read("etc/resolv.conf").starts_with("# old"));
        assert_eq!(self.read("addr"), "192.0.2.5/24\n");
        assert_eq!(self.read("route"), "192.0.2.1 eth0\n");
        assert_eq!(self.saved(), 0);
    }
    fn saved(&self) -> usize {
        let folder = self.folder.path().join("etc/sysconfig");
        std::fs::read_dir(folder).unwrap().count() - 2
    }
}

fn fixed(ip: &str, gateway: &str) -> Change {
    let dns = "198.51.100.1".parse().unwrap();
    Change::fixed(ip.parse().unwrap(), gateway.parse().unwrap(), dns).unwrap()
}

#[test]
fn a_working_change_stays() {
    let Some(nas) = FakeNas::new() else { return };
    let (code, log) = nas.run(&fixed("192.0.2.10/24", "192.0.2.2"));
    assert_eq!(code, 0, "{log}");
    assert_eq!(nas.read("addr"), "192.0.2.10/24\n");
    assert_eq!(nas.read("route"), "192.0.2.2 eth0\n");
    assert_eq!(nas.read("etc/resolv.conf"), "nameserver 198.51.100.1\n");
    assert_eq!(nas.saved(), 0);
    let (code, log) = nas.run(&Change::Dhcp);
    assert_eq!(code, 0, "{log}");
    assert_eq!(nas.read("addr"), "192.0.2.77/24\n");
}

#[test]
fn a_change_without_gateway_is_taken_back() {
    let Some(nas) = FakeNas::new() else { return };
    let (code, log) = nas.run(&fixed("192.0.2.10/24", "192.0.2.9"));
    assert_eq!(code, script::RESTORED, "{log}");
    nas.assert_untouched();
    assert!(
        nas.read("calls")
            .contains("--manual eth0 192.0.2.10 255.255.255.0")
    );
}

#[test]
fn a_gateway_that_never_answered_is_not_missed_after_the_restore() {
    let Some(nas) = FakeNas::new() else { return };
    nas.write("alive", "");
    let (code, log) = nas.run(&fixed("192.0.2.10/24", "192.0.2.2"));
    assert_eq!(code, script::RESTORED, "{log}");
    nas.assert_untouched();
}

#[test]
fn the_old_address_does_not_pass_for_a_lease() {
    let Some(nas) = FakeNas::new() else { return };
    nas.write("stuck", "");
    let (code, log) = nas.run(&Change::Dhcp);
    assert_eq!(code, script::RESTORED, "{log}");
    nas.assert_untouched();
}

#[test]
fn a_failed_restore_says_where_the_files_are() {
    let Some(nas) = FakeNas::new() else { return };
    // The cable is pulled together with the change.
    let pulled = format!("#!/bin/sh\n: >\"$root/alive\"\n{SYNONET}\n");
    nas.write("usr/syno/sbin/synonet", &pulled);
    let (code, log) = nas.run(&fixed("192.0.2.10/24", "192.0.2.2"));
    assert_eq!(code, script::NOT_RESTORED, "{log}");
    assert!(log.contains("nasctl-net."), "{log}");
    assert_eq!(nas.saved(), 1);
}

#[test]
fn nothing_is_touched_when_a_precondition_is_missing() {
    let Some(nas) = FakeNas::new() else { return };
    // 192.0.2.2 answers, so somebody else has it.
    let (code, log) = nas.run(&fixed("192.0.2.2/24", "192.0.2.1"));
    assert_eq!(code, script::REFUSED, "{log}");
    nas.write("addr", "192.0.2.6/24\n");
    let (code, _) = nas.run(&fixed("192.0.2.10/24", "192.0.2.1"));
    assert_eq!(code, script::REFUSED);
    nas.write("addr", "192.0.2.5/24\n");
    nas.assert_untouched();
    assert!(!nas.folder.path().join("calls").exists());
}

fn dsm(changed: Arc<Mutex<bool>>) -> FakeDsm {
    let c1 = changed.clone();
    FakeDsm::new()
        .handle(move |c| {
            let new = *changed.lock().unwrap();
            (c.api == "SYNO.Core.Network.Interface").then(|| {
                Ok(json!([
                    {"ifname": "eth0", "ip": if new { "192.0.2.20" } else { "192.0.2.10" },
                     "mask": "255.255.255.0", "use_dhcp": false, "mac": "00:11:32:00:00:00",
                     "type": "lan", "status": "connected"},
                    {"ifname": "eth1", "ip": "192.0.2.30", "mask": "255.255.255.0",
                     "use_dhcp": true, "type": "lan", "status": "connected"},
                ]))
            })
        })
        .handle(move |c| {
            let new = *c1.lock().unwrap();
            (c.api == "SYNO.Core.Network").then(|| {
                Ok(
                    json!({"gateway": "192.0.2.1", "gateway_info": {"ifname": "eth0"},
                    "dns_primary": if new { "198.51.100.1" } else { "192.0.2.1" }}),
                )
            })
        })
}

fn change_args(ip: &str) -> Args {
    Args {
        command: Command::Static {
            iface: "eth0".into(),
            address: ip.parse().unwrap(),
            gateway: "192.0.2.1".parse().unwrap(),
            dns: "198.51.100.1".parse().unwrap(),
        },
    }
}

#[test]
fn the_plan_is_shown_and_must_be_confirmed() {
    let changed = Arc::new(Mutex::new(false));
    let dsm = dsm(changed.clone());
    let mut ctx = dsm.ctx();
    let e = run(&ctx, &change_args("192.0.2.20/24")).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    let shown = e.to_string();
    for part in [
        "192.0.2.10 255.255.255.0 (fixed) -> 192.0.2.20/24",
        "nasctl is connected to this address",
        "eth1 (192.0.2.30) is in the same subnet",
        "DNS server: 192.0.2.1 -> 198.51.100.1",
    ] {
        assert!(shown.contains(part), "{part} in {shown}");
    }
    assert!(dsm.writes().is_empty());
    ctx.yes = true;
    let e = run(&ctx, &change_args("192.0.2.30/24")).unwrap_err();
    assert!(e.to_string().contains("eth1 already has"), "{e}");
    ctx.root = Box::new(FakeRoot::new(move |job| {
        assert!(job.script.contains("iface='eth0'\nip='192.0.2.20'"));
        *changed.lock().unwrap() = true;
        Ok(RootOutput {
            exit: 0,
            output: "ok\n".into(),
        })
    }));
    let o = run(&ctx, &change_args("192.0.2.20/24")).unwrap();
    assert_eq!((o.exit, &o.data["as_planned"]), (0, &json!(true)));
    assert!(!o.data.to_string().contains("00:11"));
}

#[test]
fn failures_on_the_nas_are_not_called_success() {
    for (exit, part) in [
        (script::REFUSED, "why"),
        (script::RESTORED, "old setup is back"),
        (script::NOT_RESTORED, "could NOT be restored"),
        (124, "status 124"),
    ] {
        let mut ctx = dsm(Arc::default()).ctx();
        ctx.yes = true;
        ctx.root = Box::new(FakeRoot::new(move |_| {
            Ok(RootOutput {
                exit,
                output: "why\n".into(),
            })
        }));
        let e = run(&ctx, &change_args("192.0.2.20/24")).unwrap_err();
        assert!(e.to_string().contains(part), "{e}");
    }
    let mut ctx = dsm(Arc::default()).ctx();
    ctx.yes = true;
    ctx.root = Box::new(FakeRoot::new(|_| Err(Error::Unreachable("timeout".into()))));
    let e = run(&ctx, &change_args("192.0.2.20/24")).unwrap_err();
    assert_eq!(e.exit_code(), 6);
    assert!(e.to_string().contains("look for it at 192.0.2.20"), "{e}");
}

#[test]
fn the_address_in_use() {
    assert_eq!(
        connected_to("https://192.0.2.1:5001", "192.0.2.1"),
        Some(true)
    );
    assert_eq!(connected_to("https://192.0.2.1", "192.0.2.2"), Some(false));
    assert_eq!(
        connected_to("https://[2001:db8::1]:5001", "192.0.2.2"),
        Some(false)
    );
    assert_eq!(connected_to("https://nas.example:5001", "192.0.2.2"), None);
}
