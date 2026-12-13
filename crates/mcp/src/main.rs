//! `droiddbg-mcp`: a Model Context Protocol server for DroidDbg.
//!
//! It lets an AI assistant use the debugger: the assistant calls tools
//! such as `attach`, `set_breakpoint` or `backtrace`, and this program
//! carries them out through the daemon. It speaks MCP over its standard
//! streams, one JSON-RPC message per line, which is how assistants start
//! local tools.

mod link;
mod remote;
mod tools;

use std::io::{BufRead, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use droiddbg_proto::secure::Pairing;
use serde_json::{json, Value};

use link::{Remote, Transport};
use tools::{Guard, Server};

/// How often, between requests, stopped processes are looked after.
const IDLE_LOOK: Duration = Duration::from_millis(500);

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
                          --spawn is the command, so it comes last:
                          --spawn su -c 'droiddbgd --stdio'
    --listen <PORT>       Wait on this TCP port for a daemon on another
                          machine, such as a phone, to connect here. The
                          connection is encrypted with a key kept in
                          ~/.droiddbg/remote.key; only a daemon that was
                          given that key is taken.
    --pair <HOST:PORT>    Print the one line to paste into the DroidDbg app
                          so that it connects to --listen PORT on this
                          machine, HOST being this machine's address as the
                          phone sees it. Then exit.
    -V, --version         Print version
    -h, --help            Print help

An assistant can be wrong, so by default it may look but not break:

    --allow-write         Offer write_memory, set_register, drop_signal and
                          breakpoints that hook calls, which change the
                          program being looked at.
    --allow-system        Let it attach to, write to and restart what the
                          device depends on: init, Android's system
                          processes, the root manager, DroidDbg itself.
    --hold-seconds <N>    Detach from a process that has been stopped for N
                          seconds with no tool called, so that a forgotten
                          session does not leave an app frozen. Default 60;
                          0 never detaches.

    --dump-dir <DIR>      Where dump_memory, dump_module and find_dex save
                          files, on this machine. Default ~/.droiddbg/dumps.
                          Nothing is written anywhere else.
";

const INSTRUCTIONS: &str = "\
DroidDbg is a debugger for native code in running processes on Linux and rooted Android. \
Typical use: list_processes to find the pid; memory_map, find_symbols, disassemble, read_memory \
and search_memory to look around without disturbing the process; attach to stop it; then \
set_breakpoint or set_watchpoint and resume with wait_ms to catch code as it runs; registers, \
backtrace, stack and step to see what it does; detach when done. A breakpoint can carry a \
condition, and with log it notes every call of a function, its arguments and what it returns, \
without stopping the app: read the notes with breakpoint_log. Where writing is allowed, a \
breakpoint can also hook a call: change its arguments with set, what it returns with \
set_on_return, or return at once without running it with return_at_once. strings and find_references \
lead from a text to the code that uses it; value_search and value_refine find where a number \
is kept; trace_syscalls and syscall_log show the files and sockets a process touches; signals \
chooses which signals stop the process, to catch a crash where it happens; changed_code \
finds hooks and patches in loaded code and imports redirected ones in import tables; \
jni_methods leads from a Java native method to its code; functions lists a library's \
functions, also those of one stripped of its names, and calls what one of them calls; dump_module, find_dex and dump_memory save libraries, \
Java code and memory to files for other tools, as they are after unpacking; patches \
and revert_patch undo memory writes. Attaching stops the process, \
so do not leave it attached longer than needed. Addresses are hexadecimal, and function names \
are accepted wherever an address is. The person who started this server decides how far it \
goes: unless they allowed more, memory and registers cannot be changed, the processes the \
device depends on cannot be stopped, and a process left stopped with no tool called is \
detached after a while. When a tool says it was refused for one of these reasons, tell the \
person; do not look for another way to do it.";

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

/// Where dumps go unless `--dump-dir` says otherwise.
fn default_dumps() -> PathBuf {
    match std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        Some(home) => PathBuf::from(home).join(".droiddbg").join("dumps"),
        None => PathBuf::from("droiddbg-dumps"),
    }
}

fn main() -> ExitCode {
    let mut transport = Transport::Spawn(default_daemon());
    let mut guard = Guard::default();
    let mut dumps = default_dumps();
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
            "--listen" => {
                let Some(port) = args.next().and_then(|v| v.parse::<u16>().ok()) else {
                    return usage_error("--listen needs a port number");
                };
                let key = match remote::key() {
                    Ok(key) => key,
                    Err(e) => return failure(&format!("cannot keep a key: {e}")),
                };
                match TcpListener::bind(("0.0.0.0", port)) {
                    Ok(listener) => transport = Transport::Listen(Remote::listen(listener, key)),
                    Err(e) => return failure(&format!("cannot listen on port {port}: {e}")),
                }
            }
            "--pair" => {
                let Some(addr) = args.next() else {
                    return usage_error("--pair needs host:port");
                };
                let key = match remote::key() {
                    Ok(key) => key,
                    Err(e) => return failure(&format!("cannot keep a key: {e}")),
                };
                return match Pairing::parse(&format!("{addr}#{key}")) {
                    Ok(pairing) => {
                        println!("{pairing}");
                        ExitCode::SUCCESS
                    }
                    Err(why) => usage_error(&why),
                };
            }
            "--allow-write" => guard.write = true,
            "--allow-system" => guard.system = true,
            "--hold-seconds" => match args.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(0) => guard.hold = None,
                Some(seconds) => guard.hold = Some(Duration::from_secs(seconds)),
                None => return usage_error("--hold-seconds needs a number of seconds"),
            },
            "--dump-dir" => match args.next() {
                Some(dir) => dumps = PathBuf::from(dir),
                None => return usage_error("--dump-dir needs a directory"),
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

    // Files are named by the server and kept to this one directory; an
    // absolute path lets the assistant open them whatever its own.
    let dumps = match std::env::current_dir() {
        Ok(here) if dumps.is_relative() => here.join(dumps),
        _ => dumps,
    };
    let mut server = Server::new(transport, guard, dumps);
    // Requests are read on a thread of their own, so that the time between
    // two of them can be used to look after what was left stopped.
    let (tx, requests) = mpsc::channel();
    thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdout = std::io::stdout();
    loop {
        let line = match requests.recv_timeout(IDLE_LOOK) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                server.idle();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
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

fn failure(message: &str) -> ExitCode {
    eprintln!("droiddbg-mcp: {message}");
    ExitCode::FAILURE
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
        "tools/list" => json!({"tools": tools::definitions(server.guard())}),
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
