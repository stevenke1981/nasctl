use super::protocol::{Runner, Server};
use super::tools::tools;
use crate::outcome::Outcome;
use crate::testing::FakeDsm;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn call(s: &Server, id: u64, tool: &str) -> Value {
    s.handle(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": tool, "arguments": {}}}))
        .unwrap()["result"]
        .clone()
}

fn text(r: &Value) -> String {
    r["content"][0]["text"].as_str().unwrap().to_string()
}

#[test]
fn a_call_that_takes_too_long_is_given_up_and_the_next_waits_for_it() {
    let started = Arc::new(AtomicUsize::new(0));
    let counter = started.clone();
    let runner: Runner = Arc::new(move |_, _, _| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(700));
        }
        Ok(Outcome::new(json!({"ok": true}), "done"))
    });
    let s = Server::with(
        FakeDsm::new().ctx(),
        tools(),
        runner,
        Duration::from_millis(100),
    );
    let first = call(&s, 1, "alert");
    assert_eq!(first["isError"], true);
    assert!(text(&first).contains("given up"), "{first}");
    // The abandoned call still runs: a new one is refused, not started on top of it.
    let second = call(&s, 2, "alert");
    assert_eq!(second["isError"], true);
    assert!(text(&second).contains("still running"), "{second}");
    assert_eq!(started.load(Ordering::SeqCst), 1);
    std::thread::sleep(Duration::from_millis(800));
    let third = call(&s, 3, "alert");
    assert_eq!(third["isError"], false, "{third}");
    assert_eq!(started.load(Ordering::SeqCst), 2);
}

#[test]
fn a_panic_in_a_command_is_an_error_result_and_frees_the_server() {
    let runner: Runner = Arc::new(|_, _, _| panic!("a bug"));
    let s = Server::with(
        FakeDsm::new().ctx(),
        tools(),
        runner,
        Duration::from_secs(5),
    );
    let r = call(&s, 1, "alert");
    assert_eq!(r["isError"], true);
    assert!(text(&r).contains("internal error"));
    assert_eq!(call(&s, 2, "alert")["isError"], true);
    assert!(!text(&call(&s, 3, "alert")).contains("still running"));
}

#[test]
fn secrets_that_a_command_missed_do_not_reach_the_model() {
    let runner: Runner = Arc::new(|_, _, _| {
        Ok(Outcome::new(
            json!({"api_key": "zzz-secret", "note": "a\u{1b}[2Jb", "items": [{"password": "pw1"}]}),
            "login password=hunter2 ok\u{1b}[31m",
        ))
    });
    let s = Server::with(
        FakeDsm::new().ctx(),
        tools(),
        runner,
        Duration::from_secs(5),
    );
    let r = call(&s, 1, "alert");
    let all = r.to_string();
    for leaked in ["zzz-secret", "pw1", "hunter2", "\u{1b}"] {
        assert!(!all.contains(leaked), "{leaked} in {all}");
    }
    assert_eq!(r["structuredContent"]["note"], "a\\u{1b}[2Jb");
}

#[test]
fn ransom_scan_cannot_run_for_hours() {
    // Three searches, each limited by `--timeout-minutes` (up to 1440): the tool fixes it.
    let t = tools()
        .into_iter()
        .find(|t| t.name == "ransom_scan")
        .unwrap();
    let argv = t.argv(&serde_json::Map::new()).unwrap();
    assert!(
        argv.contains(&"--timeout-minutes=1".to_string()),
        "{argv:?}"
    );
    let asked = serde_json::from_value(json!({"timeout_minutes": 1440})).unwrap();
    assert!(t.argv(&asked).unwrap_err().contains("unknown argument"));
    assert!(
        !t.definition()["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .contains_key("timeout_minutes")
    );
}
