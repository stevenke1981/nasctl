//! Steps that do not happen must not stop others, and a lock-out has to be taken back.
use super::*;

const FIREWALL: &str = "SYNO.Core.Security.Firewall";

#[test]
fn without_a_staging_folder_only_the_admin_step_is_refused() {
    let nas = FakeNas::weak(&[]);
    let mut c = ctx(&nas);
    c.config.deploy.stage_dir = " ".into();
    c.root = Box::new(crate::root::TaskRunner);
    let o = run(&c, &Args::default(), &open).unwrap();
    assert!(refused(&o, "deploy.stage_dir"), "{}", o.text);
    let plan = o.data["plan"].as_array().unwrap();
    assert!(plan.iter().all(|s| s["change"] != "admin"));
    assert_eq!(nas.get("/active/eth0/policy"), "drop", "{}", o.text);
}

/// The runner can also ask for something else, e.g. the password again in a kept session.
#[test]
fn a_root_script_that_needs_input_does_not_stop_the_firewall() {
    let nas = FakeNas::weak(&[]);
    let mut c = ctx(&nas);
    c.root = Box::new(FakeRoot::new(|_| {
        Err(Error::need("no password", &["password"]))
    }));
    let o = run(&c, &Args::default(), &open).unwrap();
    assert_eq!(o.exit, 1);
    assert!(!o.text.contains("not attempted"), "{}", o.text);
    assert_eq!(nas.get("/active/eth0/policy"), "drop");
}

#[test]
fn an_unknown_address_of_the_nas_is_no_proof_of_a_lan_session() {
    let mut nas = FakeNas::weak(&[]);
    // A reverse proxy on the NAS: DSM logs the NAS's own address.
    nas.set("/log", json!([log("192.168.1.10", "ops", true)]));
    nas.dsm = nas.dsm.fails("SYNO.Core.Network.Interface", "list", 105);
    let args = Args {
        only: vec![Change::Firewall, Change::Router],
        ..Args::default()
    };
    let o = run(&ctx(&nas), &args, &open).unwrap();
    assert_eq!(o.data["refused"].as_array().unwrap().len(), 2, "{}", o.text);
    assert!(refused(&o, "own addresses are not known") && refused(&o, "105"));
    assert!(nas.dsm.writes().is_empty());
}

/// The undo needs the connection from before the change.
#[test]
fn the_old_connection_is_used_before_and_after_every_attempt() {
    let nas = FakeNas::weak(&[]);
    let calls = Cell::new(0);
    let tries = Cell::new(0);
    let shut = |_: &str, _: u16| {
        let all = nas.dsm.calls();
        let last = all.last().unwrap();
        assert_eq!((last.api.as_str(), last.method.as_str()), (FIREWALL, "get"));
        assert!(
            all.len() > calls.get(),
            "nothing was sent since the last attempt"
        );
        calls.set(all.len());
        tries.set(tries.get() + 1);
        false
    };
    firewall_step(&nas, &shut);
    assert_eq!(
        tries.get(),
        6,
        "three after the change, three after the undo"
    );
    // Three seconds for each of several addresses, three attempts, two pauses.
    assert!(crate::dsm::link::KEEP_IDLE >= Duration::from_secs(60));
}

#[test]
fn both_parts_of_the_undo_are_tried() {
    // DSM rejects the old profile: the firewall has to be off all the same.
    let mut nas = FakeNas::weak(&[]);
    let mut stored = 0;
    nas.dsm = nas.dsm.handle(move |c| {
        let set = c.api.ends_with("Firewall.Profile") && c.method == "set";
        stored += usize::from(set);
        (set && stored > 1).then(|| Err(Error::failed("rejected")))
    });
    let active = nas.clone();
    let shut = move |_: &str, _: u16| active.get("/firewall/enable_firewall") == false;
    let message = firewall_step(&nas, &shut).to_string();
    assert_eq!(nas.get("/firewall/enable_firewall"), false, "{message}");
    assert!(message.contains("can connect again") && message.contains("rejected"));

    // Switching off fails: the old profile is stored all the same.
    let mut nas = FakeNas::weak(&[]);
    let old = nas.get("/profile");
    nas.dsm = nas.dsm.fails(FIREWALL, "set", 117);
    let message = firewall_step(&nas, &|_, _| false).to_string();
    assert_eq!(nas.get("/profile"), old);
    assert!(
        message.contains("117") && message.contains("RESET"),
        "{message}"
    );
}
