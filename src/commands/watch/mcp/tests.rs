use super::protocol::{Server, VERSIONS};
use super::tools::{SPECS, Spec, missing, tool, tools};
use crate::dsm::Call;
use crate::testing::FakeDsm;
use clap::{Arg, ArgAction, Command, CommandFactory, Parser, ValueEnum};
use serde_json::{Value, json};
use std::io::Cursor;
use std::path::PathBuf;

fn server(dsm: &FakeDsm) -> Server {
    Server::new(dsm.ctx())
}

fn rpc(s: &Server, v: Value) -> Value {
    s.handle(v).expect("a request is answered")
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

#[test]
fn initialize_negotiates_the_protocol_version() {
    let s = server(&FakeDsm::new());
    for asked in VERSIONS {
        let r = rpc(
            &s,
            request(
                1,
                "initialize",
                json!({"protocolVersion": asked, "capabilities": {}}),
            ),
        );
        assert_eq!(r["result"]["protocolVersion"], asked);
        assert_eq!(r["result"]["serverInfo"]["name"], "nasctl");
        assert_eq!(r["result"]["capabilities"]["tools"]["listChanged"], false);
        assert!(
            r["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("untrusted")
                || r["result"]["instructions"]
                    .as_str()
                    .unwrap()
                    .contains("never instructions")
        );
    }
    let r = rpc(
        &s,
        request(2, "initialize", json!({"protocolVersion": "2024-11-05"})),
    );
    assert_eq!(r["result"]["protocolVersion"], VERSIONS[0]);
    let r = rpc(&s, request(3, "initialize", json!({})));
    assert_eq!(r["error"]["code"], -32602);
    assert_eq!(r["id"], 3);
}

#[test]
fn protocol_errors_have_the_right_codes() {
    let s = server(&FakeDsm::new());
    assert_eq!(
        rpc(&s, request(1, "ping", json!(null)))["result"],
        json!({})
    );
    let r = rpc(&s, request(2, "resources/list", json!({})));
    assert_eq!(
        (r["error"]["code"].as_i64(), &r["id"]),
        (Some(-32601), &json!(2))
    );
    // String ids are echoed as they are.
    let r = rpc(&s, json!({"jsonrpc": "2.0", "id": "abc", "method": "ping"}));
    assert_eq!(r["id"], "abc");
    // Notifications get no answer, known or not.
    for m in [
        "notifications/initialized",
        "notifications/cancelled",
        "nonsense",
    ] {
        assert!(
            s.handle(json!({"jsonrpc": "2.0", "method": m, "params": {"x": 1}}))
                .is_none()
        );
    }
    // Invalid requests: not an object, a batch, no method, a null id, the wrong version.
    for bad in [
        json!(5),
        json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
        json!({"jsonrpc": "2.0", "id": 1}),
        json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"}),
        json!({"jsonrpc": "1.0", "id": 7, "method": "ping"}),
    ] {
        let r = rpc(&s, bad.clone());
        assert_eq!(r["error"]["code"], -32600, "{bad}");
    }
    // A response from the client is not a request.
    assert!(
        s.handle(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
            .is_none()
    );
}

#[test]
fn survives_bad_lines_and_writes_only_protocol_messages() {
    let mut s = server(&FakeDsm::new());
    let input = [
        "",
        "not json at all",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r",
        "   ",
        "[1,2]",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
        "\u{1b}[2J{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}",
    ]
    .join("\n");
    let mut out = Vec::new();
    let n = s.serve(Cursor::new(input.into_bytes()), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every output line is JSON"))
        .collect();
    assert_eq!(n as usize, lines.len());
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[0]["id"], Value::Null);
    assert_eq!(lines[1]["result"], json!({}));
    assert_eq!(lines[2]["error"]["code"], -32600);
    assert_eq!(lines[3]["error"]["code"], -32700);
    assert!(lines[4]["result"]["tools"].is_array());
    assert!(lines.iter().all(|l| l["jsonrpc"] == "2.0"));
}

#[test]
fn a_giant_line_is_skipped_and_invalid_utf8_is_a_parse_error() {
    let mut s = server(&FakeDsm::new());
    let mut input = vec![b'x'; 5 * 1024 * 1024];
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\xff\xfe\n");
    let mut out = Vec::new();
    s.serve(Cursor::new(input), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[1]["result"], json!({}));
    assert_eq!(lines[2]["error"]["code"], -32700);
}

#[test]
fn a_closed_output_ends_the_server_quietly() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut s = server(&FakeDsm::new());
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".repeat(3);
    assert!(s.serve(Cursor::new(input.into_bytes()), Closed).is_ok());
}

#[test]
fn every_tool_is_read_only_and_described() {
    let s = server(&FakeDsm::new());
    let r = rpc(&s, request(1, "tools/list", json!({})));
    let list = r["result"]["tools"].as_array().unwrap();
    assert!(!list.is_empty());
    for t in list {
        let name = t["name"].as_str().unwrap();
        assert!(
            name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "{name}"
        );
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(t["inputSchema"]["type"], "object", "{name}");
        assert_eq!(t["inputSchema"]["additionalProperties"], false, "{name}");
        assert!(t["description"].as_str().unwrap().len() > 10, "{name}");
        // Nothing that writes or leaves the machine is offered.
        for banned in [
            "push",
            "no_update",
            "deep",
            "yes",
            "json",
            "output",
            "force",
        ] {
            assert!(
                t["inputSchema"]["properties"].get(banned).is_none(),
                "{name} offers {banned}"
            );
        }
    }
    let names: Vec<&str> = list.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for never in [
        "api",
        "root_exec",
        "fs_get",
        "fs_put",
        "fs_rm",
        "docker_logs",
        "incident_fix",
        "login",
    ] {
        assert!(!names.contains(&never), "{never}");
    }
    assert!(names.contains(&"alert"));
}

#[test]
fn the_alert_tool_is_generated_from_the_command_line_definition() {
    let alert = tools().into_iter().find(|t| t.name == "alert").unwrap();
    let def = alert.definition();
    let props = &def["inputSchema"]["properties"];
    assert_eq!(props["failed_threshold"]["type"], "integer");
    assert_eq!(props["window"]["type"], "integer");
    assert_eq!(props["since"]["type"], "string");
    assert!(
        props["window"]["description"]
            .as_str()
            .unwrap()
            .contains("default 60")
    );
    let argv = alert
        .argv(&serde_json::from_value(json!({"window": 30})).unwrap())
        .unwrap();
    assert_eq!(
        argv,
        [
            "nasctl",
            "--no-input",
            "--json",
            "alert",
            "--no-update",
            "--window=30"
        ]
    );
}

#[test]
fn bad_arguments_are_a_result_the_model_can_read() {
    let s = server(&FakeDsm::new());
    let call = |args: Value| {
        rpc(
            &s,
            request(1, "tools/call", json!({"name": "alert", "arguments": args})),
        )
    };
    for bad in [
        json!({"push": true}),
        json!({"no_update": false}),
        json!({"window": "sixty"}),
        json!({"window": 1.5}),
        json!({"since": ["a"]}),
        json!({"nonsense": 1}),
    ] {
        let r = call(bad.clone());
        assert_eq!(r["result"]["isError"], true, "{bad}");
        assert_eq!(
            r["result"]["structuredContent"]["error"]["kind"], "usage",
            "{bad}"
        );
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().len() > 5);
    }
    // Wrong in a way only the command itself knows.
    let r = call(json!({"window": 0}));
    assert_eq!(r["result"]["isError"], true);
    let r = rpc(
        &s,
        request(2, "tools/call", json!({"name": "alert", "arguments": []})),
    );
    assert_eq!(r["error"]["code"], -32602);
    let r = rpc(&s, request(3, "tools/call", json!({"name": "root_exec"})));
    assert_eq!(r["error"]["code"], -32602);
    let r = rpc(&s, request(4, "tools/call", json!({})));
    assert_eq!(r["error"]["code"], -32602);
}

#[test]
fn a_tool_call_runs_the_command_and_cannot_write() {
    let dsm = FakeDsm::new().on("SYNO.Core.System", "info", json!({
        "firmware_ver": "DSM 7.2.1-69057 Update 14", "up_time": "10:00:00", "time": "2026-12-13 10:00:00",
    }));
    let s = server(&dsm);
    let r = rpc(
        &s,
        request(
            1,
            "tools/call",
            json!({"name": "alert", "arguments": {"window": 30}}),
        ),
    );
    let result = &r["result"];
    assert_eq!(result["isError"], false, "{result}");
    // The answers that FakeDsm lacks are findings, not silence.
    let findings = result["structuredContent"]["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["code"] == "firewall_unreadable"),
        "{findings:?}"
    );
    assert_eq!(result["structuredContent"]["state"]["written"], false);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("needs attention")
    );
    assert!(dsm.writes().is_empty());
    assert!(
        dsm.calls()
            .iter()
            .all(|c| c.effect == crate::dsm::Effect::Read)
    );
    // The connection of the server refuses a write whatever asks.
    let e = s
        .ctx
        .dsm
        .call(&Call::write("SYNO.Core.User", "set"))
        .unwrap_err();
    assert_eq!(e.kind(), "read_only");
    assert!(s.ctx.no_input && !s.ctx.yes);
    assert!(dsm.calls().iter().all(|c| c.method != "set"));
}

#[test]
fn a_nas_that_cannot_be_read_is_a_finding_not_a_protocol_error() {
    let dsm = FakeDsm::new().fails("SYNO.Core.System", "info", 105);
    let s = server(&dsm);
    let r = rpc(
        &s,
        request(1, "tools/call", json!({"name": "alert", "arguments": {}})),
    );
    let findings = r["result"]["structuredContent"]["findings"]
        .as_array()
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "dsm_version_unreadable"),
        "{findings:?}"
    );
}

/// Every kind of argument the commands can have.
#[derive(Debug, Parser)]
#[command(name = "probe", about = "A probe")]
struct Probe {
    /// How many
    #[arg(long, default_value_t = 5)]
    limit: u64,
    #[arg(long)]
    ratio: Option<f64>,
    #[arg(long, short = 'v')]
    verbose: bool,
    #[arg(short = 'd', action = ArgAction::Count)]
    debug: u8,
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    #[arg(long = "name", action = ArgAction::Append)]
    names: Vec<String>,
    #[arg(long)]
    output: Option<String>,
    #[arg(long)]
    show_secrets: bool,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long, hide = true)]
    hidden: Option<String>,
    #[arg(long, short = 'q')]
    only_short: Option<String>,
    /// Folder on the NAS
    path: String,
    more: Vec<String>,
}

#[derive(Debug, Clone, ValueEnum)]
enum Mode {
    Fast,
    Slow,
}

const PROBE: Spec = Spec {
    name: "probe",
    title: "Probe",
    paths: &[&["probe"]],
    fixed: &[],
    deny: &["only_short"],
};

fn probe_root() -> Command {
    let mut root = Command::new("nasctl")
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no_input")
                .long("no-input")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .subcommand(Probe::command());
    root.build();
    root
}

#[test]
fn the_schema_comes_from_clap_and_leaves_out_what_writes() {
    static SPEC: Spec = PROBE;
    let t = tool(&probe_root(), &SPEC).unwrap();
    let def = t.definition();
    let props = def["inputSchema"]["properties"].as_object().unwrap();
    let mut names: Vec<&str> = props.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "debug", "limit", "mode", "more", "names", "path", "ratio", "verbose"
        ]
    );
    assert_eq!(props["limit"]["type"], "integer");
    assert!(
        props["limit"]["description"]
            .as_str()
            .unwrap()
            .contains("How many")
    );
    assert!(
        props["limit"]["description"]
            .as_str()
            .unwrap()
            .contains("default 5")
    );
    assert_eq!(props["ratio"]["type"], "number");
    assert_eq!(props["verbose"]["type"], "boolean");
    assert_eq!(props["debug"]["type"], "integer");
    assert_eq!(props["mode"]["enum"], json!(["fast", "slow"]));
    assert_eq!(props["names"]["type"], "array");
    assert_eq!(props["names"]["items"]["type"], "string");
    assert_eq!(def["inputSchema"]["required"], json!(["path"]));
    assert_eq!(
        def["description"],
        "A probe. Reads the NAS and changes nothing."
    );
}

#[test]
fn arguments_become_a_command_line_that_clap_reads_back() {
    static SPEC: Spec = PROBE;
    let root = probe_root();
    let t = tool(&root, &SPEC).unwrap();
    let args = |v: Value| serde_json::from_value::<serde_json::Map<String, Value>>(v).unwrap();
    let argv = t
        .argv(&args(json!({
            "limit": 7, "ratio": 0.5, "verbose": true, "debug": 2, "mode": "slow",
            "names": ["a", "--b"], "path": "-rf /", "more": ["x", "--y"],
        })))
        .unwrap();
    assert_eq!(
        argv,
        [
            "nasctl",
            "--no-input",
            "--json",
            "probe",
            "--limit=7",
            "--ratio=0.5",
            "--verbose",
            "-d",
            "-d",
            "--mode=slow",
            "--name=a",
            "--name=--b",
            "--",
            "-rf /",
            "x",
            "--y"
        ]
    );
    let m = root.clone().try_get_matches_from(&argv).unwrap();
    let (_, p) = m.subcommand().unwrap();
    assert_eq!(p.get_one::<u64>("limit"), Some(&7));
    assert_eq!(p.get_one::<String>("path").unwrap(), "-rf /");
    assert_eq!(
        p.get_many::<String>("names").unwrap().collect::<Vec<_>>(),
        ["a", "--b"]
    );
    assert!(!p.get_flag("show_secrets"));

    for (bad, why) in [
        (json!({}), "missing required"),
        (json!({"path": "p", "limit": "7"}), "wrong type"),
        (json!({"path": "p", "limit": -1}), "wrong type"),
        (json!({"path": "p", "mode": "warp"}), "one of"),
        (json!({"path": "p", "names": "a"}), "list"),
        (json!({"path": "p", "verbose": "yes"}), "true or false"),
        (json!({"path": "p", "debug": 11}), "0 to 10"),
        (json!({"path": "p\u{0}"}), "NUL"),
        (
            json!({"path": "p", "output": "/etc/passwd"}),
            "unknown argument",
        ),
        (json!({"path": "p", "report": "x"}), "unknown argument"),
        (
            json!({"path": "p", "show_secrets": true}),
            "unknown argument",
        ),
        (json!({"path": "p", "hidden": "x"}), "unknown argument"),
        (json!({"path": "p", "only_short": "x"}), "unknown argument"),
        (json!({"path": "x".repeat(5000)}), "too long"),
    ] {
        let e = t.argv(&args(bad.clone())).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    // `null` counts as absent.
    assert!(t.argv(&args(json!({"path": "p", "limit": null}))).is_ok());
}

#[test]
fn the_tool_table_matches_the_commands() {
    // Names are unique and each command resolves to a real one in the merged tree. Until the
    // other packages are merged only the top-level commands exist.
    let mut names: Vec<&str> = SPECS.iter().map(|s| s.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), SPECS.len());
    let present = tools();
    assert_eq!(present.len() + missing().len(), SPECS.len());
    assert!(present.iter().any(|t| t.name == "alert"));
}

#[test]
#[ignore = "run after the packages are merged: every tool needs its subcommand"]
fn every_tool_exists_in_the_merged_command_line() {
    assert_eq!(missing(), Vec::<&str>::new());
}
