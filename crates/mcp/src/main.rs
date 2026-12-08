//! `droiddbg-mcp`: a Model Context Protocol server for DroidDbg.
//!
//! It lets an AI assistant use the debugger: the assistant calls tools
//! such as `attach`, `set_breakpoint` or `backtrace`, and this program
//! carries them out through the daemon. It speaks MCP over its standard
//! streams, one JSON-RPC message per line, which is how assistants start
//! local tools.

mod link;
mod tools;

use std::io::{BufRead, Write};
use std::process::ExitCode;

use serde_json::{json, Value};

use link::Transport;
use tools::Server;

const USAGE: &str = "\
droiddbg-mcp - lets an AI assistant drive the DroidDbg debugger

USAGE:
    droiddbg-mcp [OPTIONS]

By default it starts the droiddbgd found next to this program.

OPTIONS:
    --socket <ADDR>       Connect to a daemon that is already running
                          instead. A leading '@' selects the abstract
                          namespace, as in @droiddbg.
    --spawn <CMD>...      Start the daemon with this command and talk to it
                          over its standard streams. Everything after
                          --spawn is the command, for example:
                          --spawn su -c 'droiddbgd --stdio'
    -V, --version         Print version
    -h, --help            Print help
";

const INSTRUCTIONS: &str = "\
DroidDbg is a debugger for native code in running processes on Linux and rooted Android. \
Typical use: list_processes to find the pid; memory_map, find_symbols, disassemble, read_memory \
and search_memory to look around without disturbing the process; attach to stop it; then \
set_breakpoint or set_watchpoint and resume with wait_ms to catch code as it runs; registers, \
backtrace, stack and step to see what it does; detach when done. strings and find_references \
lead from a text to the code that uses it; value_search and value_refine find where a number \
is kept; trace_syscalls and syscall_log show the files and sockets a process touches; patches \
and revert_patch undo memory writes. Attaching stops the process, \
so do not leave it attached longer than needed. Addresses are hexadecimal, and function names \
are accepted wherever an address is.";

/// The protocol revision answered with when the client asks for one this
/// server does not know.
const PROTOCOL: &str = "2025-06-18";
const KNOWN_PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

fn default_daemon() -> Vec<String> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("droiddbgd")))
        .filter(|path| path.exists());
    let program = match beside {
        Some(path) => path.to_string_lossy().into_owned(),
        None => "droiddbgd".to_string(),
    };
    vec![program, "--stdio".to_string()]
}

fn main() -> ExitCode {
    let mut transport = Transport::Spawn(default_daemon());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("droiddbg-mcp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--socket" => match args.next() {
                Some(addr) => transport = Transport::Socket(addr),
                None => return usage_error("--socket needs an address"),
            },
            "--spawn" => {
                let command: Vec<String> = args.by_ref().collect();
                if command.is_empty() {
                    return usage_error("--spawn needs a command");
                }
                transport = Transport::Spawn(command);
            }
            other => return usage_error(&format!("unknown argument '{other}'")),
        }
    }

    let mut server = Server::new(transport);
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(message) => handle(&mut server, &message),
            Err(e) => Some(error(Value::Null, -32700, &format!("not JSON: {e}"))),
        };
        if let Some(reply) = reply {
            if writeln!(stdout, "{reply}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                break;
            }
        }
    }
    ExitCode::SUCCESS
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("droiddbg-mcp: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Answers one message. Notifications get no answer.
fn handle(server: &mut Server, message: &Value) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str)?;
    let id = message.get("id").cloned()?;
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str);
            let version = asked
                .filter(|v| KNOWN_PROTOCOLS.contains(v))
                .unwrap_or(PROTOCOL);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "droiddbg", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools::definitions()}),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let empty = json!({});
            let args = params.get("arguments").unwrap_or(&empty);
            // A tool that fails is still an answer: the assistant reads the
            // message and decides what to do next.
            let (text, failed) = match server.call(name, args) {
                Ok(text) => (text, false),
                Err(text) => (text, true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": failed})
        }
        other => return Some(error(id, -32601, &format!("unknown method {other}"))),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}
