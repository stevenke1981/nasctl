//! A NAS with settings that writes really change, for the tests of the audit and the fix.
use super::ransom_scan::tests::searchable;
use crate::dsm::Call;
use crate::testing::{FakeDsm, dsm_error};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

pub const ME: &str = "192.168.1.5";

#[derive(Clone)]
pub struct FakeNas {
    pub state: Arc<Mutex<Value>>,
    pub dsm: FakeDsm,
}

impl FakeNas {
    /// Everything the audit complains about is wrong here; File Station finds `traces`.
    pub fn weak(traces: &'static [&'static str]) -> Self {
        Self::new(
            json!({
                "version": "DSM 7.4.1-90080 Update 2",
                "updates": {"autoupdate_enable": false},
                "firewall": {"enable_firewall": false, "profile_name": "default"},
                "active": null,
                "profile": {"name": "default", "global": {"policy": "none", "rules": []},
                            "eth0": {"policy": "allow", "rules": []}},
                "adapters": ["eth0"],
                "interfaces": [{"ifname": "eth0", "ip": "192.168.1.10"}],
                "quickconnect": true,
                "upnp": true,
                "rules": [{"enable": true, "router_port": "5001"},
                          {"enable": false, "router_port": "80"}],
                "autoblock": {"enable": false},
                "allow": [],
                "smb": {"enable_samba": true, "smb_min_protocol": 0, "smb_max_protocol": 3},
                "users": [{"name": "admin", "expired": "normal"},
                          {"name": "ops", "expired": "normal"}],
                "administrators": ["admin", "ops"],
                "packages": [
                    {"id": "PHP8.2", "name": "PHP 8.2", "version": "8.2.35-0171",
                     "additional": {"status": "running"}},
                    {"id": "Git", "version": "1-1", "additional": {"status": "running"}}],
                "worm": false,
                "shares": {
                    "docs": share(-1, 0, false),
                    "homes": share(-1, 0, false),
                },
                "log": [log(ME, "ops", true)],
            }),
            traces,
        )
    }

    /// Nothing to complain about.
    pub fn healthy() -> Self {
        let nas = Self::weak(&[]);
        let only_lan = json!({"policy": "drop", "rules": [{
            "enable": true, "policy": "allow", "port_group": "all", "ports": "", "protocol": "all",
            "source_ip": "192.168.1.0/255.255.255.0", "source_ip_group": "netmask"}]});
        nas.set(
            "/updates",
            json!({"autoupdate_enable": true, "autoupdate_type": "security"}),
        );
        nas.set("/firewall/enable_firewall", json!(true));
        nas.set("/profile/eth0", only_lan);
        nas.set("/quickconnect", json!(false));
        nas.set("/upnp", json!(false));
        nas.set("/rules", json!([]));
        nas.set(
            "/autoblock",
            json!({"enable": true, "attempts": 10, "within_mins": 5}),
        );
        nas.set("/smb/smb_min_protocol", json!(1));
        nas.set("/users/0/expired", json!("now"));
        nas.set("/packages", json!([]));
        for s in ["docs", "homes"] {
            nas.set(&format!("/shares/{s}"), share(3, 64, false));
            nas.set(&format!("/shares/{s}/snapshots"), json!([snapshot(2)]));
        }
        nas
    }

    fn new(state: Value, traces: &'static [&'static str]) -> Self {
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let dsm = searchable(FakeDsm::new(), traces).handle(move |c| {
            let mut s = shared.lock().unwrap();
            answer(&mut s, c).map(|r| r.map_err(|code| dsm_error(c, code)))
        });
        FakeNas { state, dsm }
    }

    pub fn set(&self, pointer: &str, value: Value) {
        let mut s = self.state.lock().unwrap();
        *s.pointer_mut(pointer).expect(pointer) = value;
    }
    pub fn get(&self, pointer: &str) -> Value {
        self.state
            .lock()
            .unwrap()
            .pointer(pointer)
            .cloned()
            .unwrap_or(Value::Null)
    }
}

fn share(task: i64, policy: u64, locked: bool) -> Value {
    json!({
        "schedule": {"enable_snapshot_schedule": task >= 0, "task_id": task},
        "retention": {"policyType": policy, "retainDay": 0, "hourly": 1},
        "worm_lock_enable": locked,
        "snapshots": [],
    })
}

pub fn snapshot(hours_ago: i64) -> Value {
    let t = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(hours_ago);
    json!({"time": t.strftime("GMT+00-%Y.%m.%d-%H.%M.%S").to_string(), "schedule_snapshot": true})
}

pub fn log(from: &str, user: &str, ok: bool) -> Value {
    let what = if ok {
        "signed in to [DSM] successfully via [password]."
    } else {
        "failed to sign in to [DSM] via [password] due to authorization failure."
    };
    json!({"time": "2026/12/13 11:00:00", "descr": format!("User [{user}] from [{from}] {what}")})
}

type Answer = Option<Result<Value, i64>>;

fn answer(s: &mut Value, c: &Call) -> Answer {
    let ok = |v: &Value| Some(Ok(v.clone()));
    let name = c
        .params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let merge = |to: &mut Value| {
        for (k, v) in &c.params {
            to[k] = v.clone();
        }
        Some(Ok(Value::Null))
    };
    let store = |to: &mut Value, v: Value| {
        *to = v;
        Some(Ok(Value::Null))
    };
    let done = json!({"finish": true, "success": true});
    match (c.api.trim_start_matches("SYNO."), c.method.as_str()) {
        ("Core.System", "info") => Some(Ok(json!({
            "firmware_ver": s["version"], "time": "2026-12-13 12:00:00"}))),
        ("Core.Upgrade.Setting", "get") => ok(&s["updates"]),
        ("Core.Network.Interface", "list") => ok(&s["interfaces"]),
        ("Core.Network.PPPoE", "list") => Some(Ok(json!([]))),
        ("Core.Security.Firewall", "get") => ok(&s["firewall"]),
        ("Core.Security.Firewall", "set") => merge(&mut s["firewall"]),
        ("Core.Security.Firewall.Profile", "get") => ok(&s["profile"]),
        ("Core.Security.Firewall.Profile", "set") => {
            store(&mut s["profile"], c.params["profile"].clone())
        }
        ("Core.Security.Firewall.Adapter", "list") => ok(&s["adapters"]),
        ("Core.Security.Firewall.Profile.Apply", "start") => {
            s["firewall"]["enable_firewall"] = json!(true);
            s["active"] = s["profile"].clone();
            Some(Ok(json!({"task_id": "fw1"})))
        }
        ("Core.Security.Firewall.Profile.Apply", "status") => Some(Ok(done)),
        ("Core.Security.Firewall.Profile.Apply", "stop") => Some(Ok(Value::Null)),
        ("Core.QuickConnect", "get") => Some(Ok(json!({"enabled": s["quickconnect"]}))),
        ("Core.QuickConnect", "set") => store(&mut s["quickconnect"], c.params["enabled"].clone()),
        ("Core.QuickConnect.Upnp", "get") => Some(Ok(json!({"enabled": s["upnp"]}))),
        ("Core.QuickConnect.Upnp", "set") => store(&mut s["upnp"], c.params["enabled"].clone()),
        ("Core.PortForwarding.Rules", "load") => ok(&s["rules"]),
        ("Core.PortForwarding.Rules", "save") => {
            s["rules"] = c.params["rules"].clone();
            Some(Ok(json!({"task_id": "PF1"})))
        }
        ("Core.PortForwarding.Rules", "save_status") => Some(Ok(done)),
        ("Core.Security.AutoBlock", "get") => ok(&s["autoblock"]),
        ("Core.Security.AutoBlock", "set") => merge(&mut s["autoblock"]),
        ("Core.Security.AutoBlock.Rules", "create") => {
            store(&mut s["allow"], c.params["ip"].clone())
        }
        ("Core.Security.AutoBlock.Rules", "list") => Some(Ok(json!({"ips": s["allow"]}))),
        ("Core.FileServ.SMB", "get") => ok(&s["smb"]),
        ("Core.FileServ.SMB", "set") => merge(&mut s["smb"]),
        ("Core.User", "list") => Some(Ok(json!({"users": s["users"]}))),
        ("Core.Group.Member", "list") => {
            let names = s["administrators"].as_array()?;
            let users: Vec<_> = names.iter().map(|n| json!({"name": n})).collect();
            Some(Ok(json!({"users": users})))
        }
        ("Core.Package", "list") => Some(Ok(json!({"packages": s["packages"]}))),
        ("Core.Package.Control", m @ ("start" | "stop")) => {
            let status = if m == "start" { "running" } else { "stop" };
            for p in s["packages"].as_array_mut()? {
                if p["id"] == c.params["id"] {
                    p["additional"]["status"] = json!(status);
                }
            }
            Some(Ok(Value::Null))
        }
        ("Core.SyslogClient.Log", "list") => {
            let all = s["log"].as_array()?;
            let from = c.params["start"].as_u64()? as usize;
            Some(Ok(json!({"items": all.get(from..), "total": all.len()})))
        }
        ("Core.Share.Snapshot", "get_schedule") => ok(&s["shares"][&name]["schedule"]),
        ("Core.Share.Snapshot", "set_schedule") => store(
            &mut s["shares"][&name]["schedule"],
            json!({"enable_snapshot_schedule": true, "task_id": 9}),
        ),
        ("Core.Share.Snapshot", "list") => {
            Some(Ok(json!({"snapshots": s["shares"][&name]["snapshots"]})))
        }
        ("DisasterRecovery.Retention", "info") => {
            let features = if s["worm"] == true {
                vec!["worm"]
            } else {
                vec![]
            };
            Some(Ok(json!({"adv_features": features})))
        }
        ("DisasterRecovery.Retention", "get") => ok(&s["shares"][&name]["retention"]),
        ("DisasterRecovery.Retention", "set") => merge(&mut s["shares"][&name]["retention"]),
        ("DisasterRecovery.Retention", "get_worm_lock") => Some(Ok(json!({
            "worm_lock_enable": s["shares"][&name]["worm_lock_enable"]}))),
        ("DisasterRecovery.Retention", "set_worm_lock") => store(
            &mut s["shares"][&name]["worm_lock_enable"],
            c.params["worm_lock_enable"].clone(),
        ),
        _ => None,
    }
}
