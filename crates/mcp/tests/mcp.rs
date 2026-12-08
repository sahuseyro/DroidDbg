//! Talks to the real `droiddbg-mcp` binary the way an assistant's MCP
//! client does, with a real daemon and a real target behind it.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::Duration;

use droiddbgd::{bind, serve, Config};
use serde_json::{json, Value};

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Mcp {
    fn start(name: &str) -> Mcp {
        let addr = format!("@droiddbg-mcp-test-{}-{name}", std::process::id());
        let listener = bind(&addr).expect("bind");
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        thread::spawn(move || {
            serve(
                listener,
                Config {
                    allowed_uids: vec![me],
                },
            )
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_droiddbg-mcp"))
            .args(["--socket", &addr])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start droiddbg-mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Mcp {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin, "{message}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).expect("a JSON line");
        assert_eq!(reply["jsonrpc"], "2.0");
        assert_eq!(reply["id"], id);
        reply
    }

    /// Calls a tool and returns its text and whether it reported failure.
    fn tool(&mut self, name: &str, arguments: Value) -> (String, bool) {
        let reply = self.rpc("tools/call", json!({"name": name, "arguments": arguments}));
        let result = &reply["result"];
        assert_eq!(result["content"][0]["type"], "text", "{reply}");
        (
            result["content"][0]["text"].as_str().unwrap().to_string(),
            result["isError"].as_bool().unwrap(),
        )
    }

    fn ok(&mut self, name: &str, arguments: Value) -> String {
        let (text, failed) = self.tool(name, arguments);
        assert!(!failed, "{name} failed: {text}");
        text
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Target(Child);

impl Target {
    fn spawn() -> Self {
        let child = Command::new("sh")
            .args(["-c", "while :; do :; done"])
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn sh");
        thread::sleep(Duration::from_millis(100));
        Target(child)
    }
    fn pid(&self) -> i32 {
        self.0.id() as i32
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The address after `label` in a tool's answer, as the tool printed it.
fn hex_after<'a>(text: &'a str, label: &str) -> &'a str {
    let rest = &text[text
        .find(label)
        .unwrap_or_else(|| panic!("no {label} in {text}"))
        + label.len()..];
    rest.split_whitespace().next().unwrap()
}

#[test]
fn handshake_and_tool_list() {
    let mut mcp = Mcp::start("list");
    let hello = mcp.rpc(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
    );
    assert_eq!(hello["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(hello["result"]["serverInfo"]["name"], "droiddbg");
    assert!(hello["result"]["capabilities"]["tools"].is_object());
    // A notification gets no answer; the next reply must be the ping's.
    mcp.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    assert_eq!(mcp.rpc("ping", json!({}))["result"], json!({}));

    // A version this server does not know is answered with one it does.
    let old = mcp.rpc("initialize", json!({"protocolVersion": "1999-01-01"}));
    assert_eq!(old["result"]["protocolVersion"], "2025-06-18");

    let list = mcp.rpc("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert!(tools.len() >= 20);
    for tool in tools {
        assert!(tool["name"].is_string());
        assert!(tool["description"].as_str().unwrap().len() > 10);
        assert_eq!(tool["inputSchema"]["type"], "object");
        for required in tool["inputSchema"]["required"].as_array().unwrap() {
            let name = required.as_str().unwrap();
            assert!(tool["inputSchema"]["properties"][name].is_object());
        }
    }

    assert_eq!(mcp.rpc("no/such", json!({}))["error"]["code"], -32601);
}

#[test]
fn a_debugging_session_through_tools() {
    let mut mcp = Mcp::start("session");
    let target = Target::spawn();
    let pid = target.pid();

    // Looking around needs no attach.
    assert!(mcp
        .ok("list_processes", json!({"filter": "sh"}))
        .contains(&pid.to_string()));
    assert!(mcp
        .ok("memory_map", json!({"pid": pid, "filter": "[stack]"}))
        .contains("rw-p"));
    let symbols = mcp.ok(
        "find_symbols",
        json!({"pid": pid, "query": "_exit", "max": 5}),
    );
    assert!(symbols.contains("!_exit"), "{symbols}");
    // A function name works as an address.
    assert!(!mcp
        .ok(
            "read_memory",
            json!({"pid": pid, "address": "_exit", "length": 16})
        )
        .is_empty());
    let listing = mcp.ok(
        "disassemble",
        json!({"pid": pid, "address": "_exit", "count": 4}),
    );
    assert!(listing.contains("_exit:"), "{listing}");

    // Registers need an attach, and the failure says so instead of crashing.
    let (text, failed) = mcp.tool("registers", json!({"pid": pid}));
    assert!(failed && text.contains("NotAttached"), "{text}");

    let attached = mcp.ok("attach", json!({"pid": pid}));
    assert!(attached.contains("now stopped"), "{attached}");
    let pc = hex_after(&attached, "pc = ").to_string();
    assert!(mcp.ok("registers", json!({"pid": pid})).contains(&pc[2..]));
    assert!(mcp.ok("backtrace", json!({"pid": pid})).contains("#0"));
    assert!(mcp
        .ok("stack", json!({"pid": pid, "words": 4}))
        .contains("sp+0x018"));
    assert!(mcp.ok("disassemble", json!({"pid": pid})).contains("=>"));

    let stepped = mcp.ok("step", json!({"pid": pid, "count": 5}));
    assert!(stepped.contains("step or run finished"), "{stepped}");

    // The shell loops, so a breakpoint where it was is reached again.
    mcp.ok("set_breakpoint", json!({"pid": pid, "address": pc}));
    let stop = mcp.ok("resume", json!({"pid": pid, "wait_ms": 10_000}));
    assert!(stop.contains("breakpoint") && stop.contains(&pc), "{stop}");
    assert!(mcp
        .ok("status", json!({"pid": pid}))
        .contains("1 breakpoints"));
    mcp.ok("remove_breakpoint", json!({"pid": pid, "address": pc}));

    // Running, pausing, and a wait that runs out.
    assert!(mcp.ok("resume", json!({"pid": pid})).contains("running"));
    let waited = mcp.ok("wait_for_stop", json!({"pid": pid, "timeout_ms": 100}));
    assert!(waited.contains("still running"), "{waited}");
    assert!(mcp.ok("status", json!({"pid": pid})).starts_with("Running"));
    assert!(mcp.ok("pause", json!({"pid": pid})).contains("paused"));

    let sp = hex_after(&mcp.ok("stack", json!({"pid": pid})), "sp = ").to_string();
    let sp = u64::from_str_radix(&sp[2..], 16).unwrap() & !7;
    let slot = format!("{sp:#x}");
    mcp.ok(
        "set_watchpoint",
        json!({"pid": pid, "address": slot, "access": "read_write"}),
    );
    assert!(mcp
        .ok("status", json!({"pid": pid}))
        .contains("1 watchpoints"));
    mcp.ok("remove_watchpoint", json!({"pid": pid, "address": slot}));

    let (text, failed) = mcp.tool("step", json!({"pid": pid, "kind": "sideways"}));
    assert!(failed && text.contains("into, over or out"), "{text}");
    let (text, failed) = mcp.tool("no_such_tool", json!({}));
    assert!(failed && text.contains("no tool"), "{text}");

    assert!(mcp.ok("detach", json!({"pid": pid})).contains("Detached"));
    let (_, failed) = mcp.tool("registers", json!({"pid": pid}));
    assert!(failed);
}
