use super::*;

fn rule(policy: &str, group: &str, ip: &str, ports: &str) -> Value {
    json!({
        "enable": true, "log": false, "name": "", "policy": policy, "port_direction": "",
        "port_group": if ports == "all" { "all" } else { "custom" }, "ports": ports,
        "protocol": "all", "source_ip": ip, "source_ip_group": group,
    })
}

fn firewall(profile: Value) -> Firewall {
    Firewall {
        enabled: true,
        name: "default".into(),
        profile: profile.as_object().unwrap().clone(),
        adapters: Ok(vec!["eth0".into(), "eth1".into()]),
    }
}

fn nets(n: &[&str]) -> Vec<Ipv4Net> {
    n.iter().map(|n| n.parse().unwrap()).collect()
}

const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 5);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 66);
const STRANGER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

fn open(fw: &Firewall) -> Vec<String> {
    openings(&fw.profile, fw.adapters.as_deref().unwrap_or(&[]))
}

#[test]
fn finds_every_kind_of_opening() {
    let closed = json!({"policy": "drop", "rules": [rule("allow", "netmask", "192.168.1.0/255.255.255.0", "all")]});
    let ok = firewall(json!({"eth0": closed, "eth1": closed}));
    assert_eq!(open(&ok), Vec::<String>::new());
    let one = |eth1: Value| open(&firewall(json!({"eth0": closed, "eth1": eth1})));
    for source in [
        rule("allow", "all", "", "443"),
        rule("allow", "netmask", "0.0.0.0/0.0.0.0", "all"),
        rule("allow", "iprange", "1.0.0.0-223.255.255.255", "all"),
        rule("allow", "country", "TW", "all"),
        rule("allow", "ip", "what", "all"),
    ] {
        assert_eq!(one(json!({"policy": "drop", "rules": [source]})).len(), 1);
    }
    assert_eq!(one(json!({"policy": "allow", "rules": []})).len(), 1);
    assert_eq!(one(json!({"policy": "none", "rules": []})).len(), 1);
    assert_eq!(open(&firewall(json!({"eth0": closed}))).len(), 1);
    // A disabled rule, and one behind "drop everything", do not matter.
    let mut off = rule("allow", "all", "", "443");
    off["enable"] = json!(false);
    assert!(one(json!({"policy": "drop", "rules": [off]})).is_empty());
    let late = json!({"policy": "allow", "rules": [
        rule("drop", "all", "", "all"), rule("allow", "all", "", "443")]});
    assert!(one(late).is_empty());
}

#[test]
fn hardening_never_shuts_this_computer_out() {
    for global in [
        json!({"policy": "none", "rules": []}),
        json!({"policy": "none", "rules": [rule("drop", "ip", "192.168.1.5", "all")]}),
        json!({"policy": "none", "rules": [rule("drop", "all", "", "all")]}),
        json!({"policy": "drop", "rules": []}),
        json!({"policy": "none", "rules": [rule("drop", "all", "", "5001")]}),
    ] {
        let mut fw = firewall(json!({
            "global": global,
            "eth0": {"policy": "allow", "rules": [rule("drop", "netmask", "192.168.0.0/16", "all")]},
        }));
        fw.enabled = false;
        let h = harden(&fw, &[ME], &nets(&["192.168.1.0/24"])).unwrap();
        for i in ["eth0", "eth1"] {
            assert!(admits(&h.profile, i, ME), "{global}");
            assert!(!admits(&h.profile, i, STRANGER));
        }
        assert!(openings(&h.profile, &h.interfaces).is_empty());
        assert!(h.changes[0].contains("switch the firewall on"));
    }
}

#[test]
fn existing_specific_rules_stay_and_keep_winning() {
    let denial = rule("drop", "ip", "192.168.1.66", "all");
    let camera = rule("allow", "ip", "198.51.100.7", "554");
    let web = rule("allow", "all", "", "443");
    let fw = firewall(json!({
        "name": "default", "extra": 7,
        "global": {"policy": "none", "rules": []},
        "eth0": {"policy": "allow", "rules": [denial, camera, web]},
    }));
    let h = harden(&fw, &[ME], &nets(&["192.168.1.0/24"])).unwrap();
    let rules = h.profile["eth0"]["rules"].as_array().unwrap();
    assert!(rules.contains(&denial) && rules.contains(&camera));
    let off = rules.iter().find(|r| r["ports"] == "443").unwrap();
    assert_eq!(off["enable"], false);
    assert!(!admits(&h.profile, "eth0", OTHER));
    assert_eq!(h.profile["extra"], 7);
    // The denied address still gets in on the interface that had no such rule.
    assert!(admits(&h.profile, "eth1", OTHER));
    // Doing it again changes nothing.
    let mut again = fw.clone();
    again.profile = h.profile.clone();
    let second = harden(&again, &[ME], &nets(&["192.168.1.0/24"])).unwrap();
    assert_eq!(second.profile, h.profile);
    assert!(second.changes.is_empty(), "{:?}", second.changes);
}

#[test]
fn a_rule_with_an_unknown_policy_is_reported_and_never_called_closed() {
    for odd in ["accept", "", "reject"] {
        let mut off = rule(odd, "all", "", "all");
        let profile = |r: &Value| firewall(json!({"eth0": {"policy": "drop", "rules": [r]}}));
        let fw = profile(&off);
        let open = openings(&fw.profile, &["eth0".into()]);
        assert_eq!(open.len(), 1, "{odd:?}: {open:?}");
        assert!(open[0].contains("policy that is not understood"));
        assert!(
            harden(&fw, &[ME], &[])
                .unwrap_err()
                .contains("not understood")
        );
        off["enable"] = json!(false);
        assert!(openings(&profile(&off).profile, &["eth0".into()]).is_empty());
    }
    let global = json!({"global": {"policy": "accept", "rules": []},
                        "eth0": {"policy": "drop", "rules": []}});
    assert_eq!(
        openings(&firewall(global).profile, &["eth0".into()]).len(),
        1
    );
}

#[test]
fn refuses_what_it_cannot_judge() {
    let mut fw = firewall(json!({"eth0": {"policy": "allow", "rules": []}}));
    assert!(harden(&fw, &[], &[]).is_err());
    fw.adapters = Err("DSM error 105".into());
    assert!(harden(&fw, &[ME], &[]).unwrap_err().contains("105"));
}

#[test]
fn the_stored_profile_is_judged_by_meaning() {
    let fw = firewall(json!({"eth0": {"policy": "allow", "rules": [
        rule("allow", "ip", "198.51.100.7", "554")]}}));
    let networks = nets(&["192.168.1.0/24"]);
    let h = harden(&fw, &[ME], &networks).unwrap();
    let check = |p: &Map<String, Value>| h.check(p, &fw.profile, &[ME], &networks);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut p = h.profile.clone();
        p["eth0"]["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .for_each(f);
        p
    };
    let cidr = edit(&|r| {
        if r["source_ip_group"] == "netmask" {
            r["source_ip"] = json!("192.168.1.0/24");
        }
    });
    assert_eq!(check(&cidr), Ok(()));
    let garbled = edit(&|r| r["source_ip"] = json!(""));
    assert!(check(&garbled).is_err());
    let disabled = edit(&|r| r["enable"] = json!(false));
    assert!(check(&disabled).is_err());
    assert!(check(&fw.profile).is_err());
    assert!(check(&Map::new()).is_err());
}

#[test]
fn adapter_lists_in_several_shapes() {
    for v in [
        json!(["eth0", "global"]),
        json!({"adapters": [{"ifname": "eth0"}]}),
        json!([{"id": "eth0", "name": "LAN 1"}]),
    ] {
        assert_eq!(adapter_names(&v), ["eth0"], "{v}");
    }
    assert!(adapter_names(&Value::Null).is_empty());
}
