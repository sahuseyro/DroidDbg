//! Talks to the real `droiddbg-mcp` binary the way an assistant's MCP
//! client does, with a real daemon and a real target behind it.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use droiddbg_proto::secure::{Key, Pairing};
use droiddbgd::{bind, serve, serve_remote, Config, Policy, RemoteStop};
use serde_json::{json, Value};

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Mcp {
    /// A server that may change what it looks at, as most tests need.
    fn start(name: &str) -> Mcp {
        Mcp::with(name, &["--allow-write"])
    }

    fn with(name: &str, options: &[&str]) -> Mcp {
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
            .args(options)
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
fn strings_references_patches_values_and_system_calls() {
    let mut mcp = Mcp::start("analysis");
    // A shell that keeps opening a file, with a text of ours in its memory.
    let child = Command::new("sh")
        .args([
            "-c",
            "marker=droiddbg-mcp-marker; while :; do read line < /proc/version; done",
        ])
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn sh");
    thread::sleep(Duration::from_millis(100));
    let target = Target(child);
    let pid = target.pid();

    // The command line sits on the stack, where a string search finds it.
    let strings = mcp.ok(
        "strings",
        json!({"pid": pid, "module": "[stack]", "query": "MCP-MARKER"}),
    );
    assert!(strings.contains("droiddbg-mcp-marker"), "{strings}");
    assert!(!strings.starts_with("0 strings"), "{strings}");
    let (text, failed) = mcp.tool("strings", json!({"pid": pid}));
    assert!(failed && text.contains("module"), "{text}");
    let (text, failed) = mcp.tool("strings", json!({"pid": pid, "module": "no-such-file"}));
    assert!(failed && text.contains("memory_map"), "{text}");

    let refs = mcp.ok("find_references", json!({"pid": pid, "address": "_exit"}));
    assert!(refs.contains("to 0x") && refs.contains("!_exit"), "{refs}");
    assert!(!refs.starts_with("0 references"), "{refs}");

    // A function of the C library, read back as C.
    let c = mcp.ok("decompile", json!({"pid": pid, "address": "_exit"}));
    assert!(c.starts_with("// _exit in libc"), "{c}");
    assert!(c.contains("_exit(") && c.contains('{'), "{c}");
    let (text, failed) = mcp.tool("decompile", json!({"pid": pid, "address": "0x8"}));
    assert!(failed && text.contains("no code"), "{text}");

    // An unused corner of the stack to write to.
    let map = mcp.ok("memory_map", json!({"pid": pid, "filter": "[stack]"}));
    let start = map.lines().nth(1).unwrap().split('-').next().unwrap();
    let base = u64::from_str_radix(start, 16).unwrap();
    let slot = format!("{:#x}", base + 0x40);
    mcp.ok(
        "write_memory",
        json!({"pid": pid, "address": slot, "hex": "57 1e ed 5e"}),
    );
    let patches = mcp.ok("patches", json!({"pid": pid}));
    assert!(patches.starts_with("1 patch in place"), "{patches}");
    assert!(
        patches.contains("was 00 00 00 00") && patches.contains("now 57 1e ed 5e"),
        "{patches}"
    );

    let found = mcp.ok(
        "value_search",
        json!({"pid": pid, "value": "0x5eed1e57", "max": 500}),
    );
    assert!(found.contains(&format!("{slot}  = 1592598103")), "{found}");
    // The value goes up by one, and only that place passes.
    mcp.ok(
        "write_memory",
        json!({"pid": pid, "address": slot, "hex": "58 1e ed 5e"}),
    );
    let narrowed = mcp.ok("value_refine", json!({"pid": pid, "filter": "increased"}));
    assert!(narrowed.starts_with("1 place\n"), "{narrowed}");
    assert!(narrowed.contains(&format!("{slot}  = 1592598104")));
    let same = mcp.ok(
        "value_refine",
        json!({"pid": pid, "filter": "equal", "value": 1592598104}),
    );
    assert!(same.starts_with("1 place\n"), "{same}");
    let (text, failed) = mcp.tool("value_refine", json!({"pid": pid, "filter": "bigger"}));
    assert!(failed && text.contains("increased"), "{text}");

    let reverted = mcp.ok("revert_patch", json!({"pid": pid, "address": slot}));
    assert!(reverted.contains("0 patches in place"), "{reverted}");
    assert!(mcp
        .ok(
            "read_memory",
            json!({"pid": pid, "address": slot, "length": 4})
        )
        .contains("00 00 00 00"));

    // System calls need an attach.
    let (text, failed) = mcp.tool("trace_syscalls", json!({"pid": pid, "enabled": true}));
    assert!(failed && text.contains("NotAttached"), "{text}");
    mcp.ok("attach", json!({"pid": pid}));
    let on = mcp.ok(
        "trace_syscalls",
        json!({"pid": pid, "enabled": true, "only": "openat, close"}),
    );
    assert!(
        on.contains("openat, close") && on.contains("stopped"),
        "{on}"
    );
    mcp.ok("resume", json!({"pid": pid}));
    let log = mcp.ok("syscall_log", json!({"pid": pid, "wait_ms": 500}));
    assert!(log.contains("openat("), "{log}");
    assert!(log.contains("\"/proc/version\""), "{log}");
    assert!(log.contains("close(") && log.contains(") = 0"), "{log}");
    let filtered = mcp.ok(
        "syscall_log",
        json!({"pid": pid, "wait_ms": 300, "filter": "version", "max": 3}),
    );
    assert!(filtered.contains("the last 3 shown"), "{filtered}");
    assert!(!filtered.contains("close("), "{filtered}");
    let (text, failed) = mcp.tool(
        "trace_syscalls",
        json!({"pid": pid, "enabled": true, "only": "opn"}),
    );
    assert!(failed && text.contains("opn"), "{text}");

    mcp.ok("trace_syscalls", json!({"pid": pid, "enabled": false}));
    mcp.ok("syscall_log", json!({"pid": pid, "wait_ms": 100}));
    let quiet = mcp.ok("syscall_log", json!({"pid": pid, "wait_ms": 200}));
    assert!(quiet.starts_with("0 system calls"), "{quiet}");
    mcp.ok("detach", json!({"pid": pid}));
}

/// A function is found again by the look of its first instructions, with
/// some of their bytes left open.
#[test]
fn a_signature_finds_code_by_its_look() {
    let mut mcp = Mcp::start("signature");
    let target = Target::spawn();
    let pid = target.pid();

    // The first sixteen bytes of a function of the C library.
    let dump = mcp.ok(
        "read_memory",
        json!({"pid": pid, "address": "_exit", "length": 16}),
    );
    let bytes: Vec<String> = dump
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .skip(1)
        .take(16)
        .map(str::to_string)
        .collect();
    assert_eq!(bytes.len(), 16, "{dump}");

    // As they are, looked for in the library alone.
    let exact = mcp.ok(
        "search_memory",
        json!({"pid": pid, "hex": bytes.join(" "), "module": "libc"}),
    );
    assert!(exact.contains("!_exit\n"), "{exact}");
    // With every third byte open and half of another, run together.
    let mut open = bytes.clone();
    for nth in (2..16).step_by(3) {
        open[nth] = "??".into();
    }
    open[1].replace_range(1.., "?");
    let loose = mcp.ok(
        "search_memory",
        json!({"pid": pid, "hex": open.concat(), "module": "libc"}),
    );
    assert!(loose.contains("!_exit\n"), "{loose}");
    // Anywhere in memory, which is asked of the daemon in another way.
    let anywhere = mcp.ok(
        "search_memory",
        json!({"pid": pid, "hex": open.join(" "), "max": 1000}),
    );
    assert!(anywhere.contains("!_exit\n"), "{anywhere}");
    // Kept to the function's own first bytes there is the one.
    let here = mcp.ok(
        "search_memory",
        json!({"pid": pid, "hex": open.join(" "), "address": "_exit", "length": 16}),
    );
    assert!(
        here.starts_with("1 match\n") && here.contains("!_exit\n"),
        "{here}"
    );
    let short = mcp.ok(
        "search_memory",
        json!({"pid": pid, "hex": open.join(" "), "address": "_exit", "length": 15}),
    );
    assert!(short.starts_with("0 matches"), "{short}");
    assert!(short.contains("leave open"), "{short}");

    for (arguments, why) in [
        (json!({"pid": pid, "hex": "?? 4?"}), "given whole"),
        (json!({"pid": pid, "hex": "12 3"}), "two hex digits"),
        (json!({"pid": pid, "hex": "12 zz"}), "neither a hex digit"),
        (
            json!({"pid": pid, "hex": "12", "module": "no-such-file"}),
            "memory_map",
        ),
        (
            json!({"pid": pid, "hex": "12", "address": "_exit"}),
            "length",
        ),
        (json!({"pid": pid, "hex": "12", "text": "a"}), "exactly one"),
    ] {
        let (text, failed) = mcp.tool("search_memory", arguments.clone());
        assert!(failed && text.contains(why), "{arguments}: {text}");
    }
}

/// The file a dump tool says it saved, after "to ".
fn saved_path(text: &str) -> std::path::PathBuf {
    let rest = &text[text
        .find(" to /")
        .unwrap_or_else(|| panic!("no path in {text}"))
        + 4..];
    let end = [". ", ".\n", ", "]
        .iter()
        .filter_map(|stop| rest.find(stop))
        .min()
        .unwrap_or(rest.trim_end().len() - 1);
    rest[..end].into()
}

/// A dex file of `size` bytes whose header is right, checksum and all.
fn made_dex(size: usize) -> Vec<u8> {
    let mut file: Vec<u8> = (0..size).map(|i| (i * 7) as u8).collect();
    file[..8].copy_from_slice(b"dex\n039\0");
    file[0x20..0x24].copy_from_slice(&(size as u32).to_le_bytes());
    file[0x24..0x28].copy_from_slice(&0x70u32.to_le_bytes());
    file[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let sum = droiddbg_proto::dump::dex_checksum(&file);
    file[8..12].copy_from_slice(&sum.to_le_bytes());
    file
}

#[test]
fn libraries_memory_and_dex_files_are_saved_to_files() {
    use object::{Object, ObjectSegment};

    let dir = std::env::temp_dir().join(format!("droiddbg-dumps-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut mcp = Mcp::with("dumps", &["--dump-dir", dir.to_str().unwrap()]);
    let target = Target::spawn();
    let pid = target.pid();

    // The C library, laid out again as its file: it parses, and the code
    // of a function in it is the code in memory.
    let saved = mcp.ok("dump_module", json!({"pid": pid, "module": "libc"}));
    let file = std::fs::read(saved_path(&saved)).unwrap();
    assert!(saved_path(&saved).starts_with(&dir), "{saved}");
    let elf = object::File::parse(&*file).unwrap_or_else(|e| panic!("{e}: {saved}"));
    let bias = u64::from_str_radix(
        hex_after(&saved, "image base to ")
            .trim_end_matches('.')
            .trim_start_matches("0x"),
        16,
    )
    .unwrap();
    let symbols = mcp.ok("find_symbols", json!({"pid": pid, "query": "_exit"}));
    let exit = symbols
        .lines()
        .find(|line| line.ends_with("!_exit"))
        .and_then(|line| line.split_whitespace().find(|word| word.starts_with("0x")))
        .unwrap_or_else(|| panic!("{symbols}"));
    let exit = u64::from_str_radix(exit.trim_start_matches("0x"), 16).unwrap();
    let in_file = elf
        .segments()
        .find_map(|segment| segment.data_range(exit - bias, 16).ok().flatten())
        .unwrap_or_else(|| panic!("_exit is in no part of {saved}"));
    let memory = mcp.ok(
        "dump_memory",
        json!({"pid": pid, "address": format!("{exit:#x}"), "length": 16}),
    );
    assert_eq!(
        in_file,
        std::fs::read(saved_path(&memory)).unwrap(),
        "{memory}"
    );
    // By an address inside it, the same library.
    let by_address = mcp.ok("dump_module", json!({"pid": pid, "address": "_exit"}));
    assert_eq!(saved_path(&by_address), saved_path(&saved));

    // Memory that is partly not mapped is saved with zeros for that part.
    let regions = mcp.ok("memory_map", json!({"pid": pid, "filter": "libc"}));
    let last_end = regions
        .lines()
        .filter_map(|line| line.split_once('-'))
        .filter_map(|(_, rest)| u64::from_str_radix(rest.split_whitespace().next()?, 16).ok())
        .max()
        .unwrap();
    let edge = mcp.ok(
        "dump_memory",
        json!({"pid": pid, "address": format!("{:#x}", last_end - 0x1000), "length": 0x3000}),
    );
    assert_eq!(std::fs::read(saved_path(&edge)).unwrap().len(), 0x3000);

    for (tool, arguments, why) in [
        (
            "dump_memory",
            json!({"pid": pid, "address": "0x10", "length": 16}),
            "nothing",
        ),
        (
            "dump_memory",
            json!({"pid": pid, "address": "_exit"}),
            "length",
        ),
        (
            "dump_module",
            json!({"pid": pid, "module": "no-such-file"}),
            "memory_map",
        ),
        ("dump_module", json!({"pid": pid}), "module or address"),
    ] {
        let (text, failed) = mcp.tool(tool, arguments.clone());
        assert!(failed && text.contains(why), "{tool} {arguments}: {text}");
    }

    // A dex file in this test's own memory is found and saved, and one
    // changed after it was made is told by its checksum.
    let me = std::process::id();
    let dex = made_dex(0x400);
    let at = format!("{:#x}", dex.as_ptr() as u64);
    let found = mcp.ok("find_dex", json!({"pid": me, "filter": "anon"}));
    assert!(found.contains(&format!("{at}  ")), "{found}");
    assert!(found.contains("dex 039"), "{found}");
    let kept = mcp.ok("find_dex", json!({"pid": me, "address": at, "save": true}));
    assert!(
        kept.starts_with("1 dex file\n") && kept.contains("checksum holds"),
        "{kept}"
    );
    assert_eq!(std::fs::read(saved_path(&kept)).unwrap(), dex);
    let mut changed = dex.clone();
    changed[0x200] ^= 1;
    let at = format!("{:#x}", changed.as_ptr() as u64);
    let told = mcp.ok("find_dex", json!({"pid": me, "address": at, "save": true}));
    assert!(told.contains("checksum differs"), "{told}");
    let none = mcp.ok("find_dex", json!({"pid": me, "address": "_exit"}));
    assert!(none.contains("no dex header"), "{none}");
    std::hint::black_box((&dex, &changed));

    let _ = std::fs::remove_dir_all(&dir);
}

/// The address `find_symbols` gives the function `name` of the C library.
fn function_addr(mcp: &mut Mcp, pid: i32, name: &str) -> u64 {
    let symbols = mcp.ok("find_symbols", json!({"pid": pid, "query": name}));
    let line = symbols
        .lines()
        .find(|line| line.ends_with(&format!("!{name}")))
        .unwrap_or_else(|| panic!("no {name} in {symbols}"));
    let addr = line.split_whitespace().next().unwrap();
    u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap()
}

/// A table for RegisterNatives, as a library keeps one: constant data
/// that the loader fills with addresses.
#[repr(C)]
#[allow(dead_code)] // read only by the debugger, from memory
struct NativeEntry(*const u8, *const u8, extern "C" fn());

#[allow(dead_code)]
struct NativeTable([NativeEntry; 2]);

// SAFETY: only read, never written.
unsafe impl Sync for NativeTable {}

extern "C" fn droiddbg_native_open() {}
extern "C" fn droiddbg_native_close() {}

#[used]
static NATIVES: NativeTable = NativeTable([
    NativeEntry(
        b"open\0".as_ptr(),
        b"(Ljava/lang/String;I)J\0".as_ptr(),
        droiddbg_native_open,
    ),
    NativeEntry(
        b"close\0".as_ptr(),
        b"(J)V\0".as_ptr(),
        droiddbg_native_close,
    ),
]);

#[test]
fn native_methods_are_found_in_their_tables() {
    let mut mcp = Mcp::start("natives");
    let me = std::process::id();
    let program = std::env::current_exe().unwrap();
    let program = program.file_name().unwrap().to_str().unwrap();
    let found = mcp.ok("jni_methods", json!({"pid": me, "module": program}));
    let table = format!("table at {:#x}:", std::ptr::addr_of!(NATIVES) as u64);
    assert!(found.contains(&table), "{found}");
    let open = format!(
        "    open (Ljava/lang/String;I)J  ->  {:#x}",
        droiddbg_native_open as *const () as usize
    );
    assert!(found.contains(&open), "{found}");
    assert!(found.contains("close (J)V"), "{found}");
    // The app's own libraries, of which a test has none.
    let none = mcp.ok("jni_methods", json!({"pid": me}));
    assert!(none.starts_with("0 native methods"), "{none}");
}

#[test]
fn code_changed_in_memory_is_told_from_its_file() {
    use std::os::unix::fs::FileExt;

    let mut mcp = Mcp::start("changed");
    let target = Target::spawn();
    let pid = target.pid();

    let clean = mcp.ok("changed_code", json!({"pid": pid}));
    assert!(clean.contains(": 0 changes."), "{clean}");
    assert!(!clean.contains("not its file at all"), "{clean}");

    // A hook as aarch64 code keeps it: the address it goes to, as a word.
    let exit = function_addr(&mut mcp, pid, "_exit");
    let malloc = function_addr(&mut mcp, pid, "malloc");
    let word: String = malloc
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    mcp.ok(
        "write_memory",
        json!({"pid": pid, "address": format!("{exit:#x}"), "hex": word}),
    );
    // And a change the debugger did not make, written behind its back.
    let getpid = function_addr(&mut mcp, pid, "getpid");
    std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))
        .unwrap()
        .write_all_at(&[0x90; 4], getpid)
        .unwrap();

    let found = mcp.ok("changed_code", json!({"pid": pid, "module": "libc"}));
    assert!(found.contains(": 2 changes."), "{found}");
    let ours = &found[found.find(&format!("{exit:#x}  ")).expect("the hook")..];
    let ours = &ours[..ours[1..].find("\n0x").map_or(ours.len(), |end| end + 1)];
    assert!(ours.contains("(made with write_memory)"), "{found}");
    assert!(ours.contains(&format!("leads to {malloc:#x}")), "{found}");
    assert!(ours.contains("!malloc"), "{found}");
    let theirs = &found[found.find(&format!("{getpid:#x}  ")).expect("the other")..];
    assert!(!theirs.contains("write_memory"), "{found}");
    assert!(theirs.contains("now   90 90 90 90"), "{found}");
    assert!(theirs.contains("runs  nop"), "{found}");

    // An import slot sent elsewhere is told by its name.
    let program = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let program = program.to_str().unwrap();
    let clean = mcp.ok("imports", json!({"pid": pid, "module": program}));
    assert!(clean.contains("; 0 lead somewhere other"), "{clean}");
    let all = mcp.ok(
        "imports",
        json!({"pid": pid, "module": program, "all": true}),
    );
    // A function the busy loop of the shell does not call.
    let line = all
        .lines()
        .find(|line| line.contains(" getpw"))
        .or_else(|| all.lines().nth(1))
        .unwrap_or_else(|| panic!("{all}"));
    let slot = line.split_whitespace().next().unwrap();
    let name = line.split_whitespace().nth(1).unwrap();
    let kill = function_addr(&mut mcp, pid, "kill");
    let word: String = kill
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    mcp.ok(
        "write_memory",
        json!({"pid": pid, "address": slot, "hex": word}),
    );
    let sent = mcp.ok("imports", json!({"pid": pid, "module": program}));
    assert!(sent.contains("; 1 leads somewhere other"), "{sent}");
    assert!(sent.contains(&format!("{slot}  {name}")), "{sent}");
    assert!(
        sent.contains("!kill") && sent.contains(&format!("<< not {name}")),
        "{sent}"
    );
    let (text, failed) = mcp.tool("imports", json!({"pid": pid, "module": "no-such-file"}));
    assert!(failed && text.contains("no mapped file"), "{text}");

    // Put back, the code is its file again.
    mcp.ok("revert_patch", json!({"pid": pid}));
    let back = mcp.ok(
        "changed_code",
        json!({"pid": pid, "module": "libc", "max": 5}),
    );
    assert!(back.contains(": 1 change."), "{back}");
}

/// The line of `listing` for the function at `addr`, if it has one.
fn line_at(listing: &str, addr: u64) -> Option<&str> {
    let start = format!("{addr:#x}  ");
    listing.lines().find(|line| line.starts_with(&start))
}

#[test]
fn functions_are_listed_also_where_no_symbol_names_them() {
    let mut mcp = Mcp::start("functions");
    let target = Target::spawn();
    let pid = target.pid();

    // libc names its functions: malloc is listed where find_symbols has it.
    let malloc = function_addr(&mut mcp, pid, "malloc");
    let named = mcp.ok(
        "functions",
        json!({"pid": pid, "module": "libc", "filter": "malloc"}),
    );
    let line = line_at(&named, malloc).unwrap_or_else(|| panic!("{named}"));
    assert!(line.ends_with(" malloc"), "{line}");

    // The shell is stripped of its names; its unwind table still has its
    // functions, the largest first when asked for.
    let program = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let program = program.to_str().unwrap();
    let all = mcp.ok(
        "functions",
        json!({"pid": pid, "module": program, "unnamed": true, "sort": "size", "max": 30}),
    );
    let head = all.lines().next().unwrap();
    let total: usize = head
        .split(" has ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{all}"));
    assert!(total > 50, "{all}");
    let sizes: Vec<u64> = all
        .lines()
        .filter(|line| line.starts_with("0x"))
        .map(|line| line.split_whitespace().nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(sizes.len(), 30, "{all}");
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{all}");
    assert!(all
        .lines()
        .filter(|l| l.starts_with("0x"))
        .all(|l| l.ends_with("(no name)")));
    // Each starts a function: the largest reads back as code from there.
    let largest = all.lines().find(|l| l.starts_with("0x")).unwrap();
    let addr = largest.split_whitespace().next().unwrap();
    let code = mcp.ok(
        "disassemble",
        json!({"pid": pid, "address": addr, "count": 4}),
    );
    assert!(code.contains(addr.trim_start_matches("0x")), "{code}");

    let (text, failed) = mcp.tool(
        "functions",
        json!({"pid": pid, "module": "libc", "sort": "name"}),
    );
    assert!(failed && text.contains("sort is address or size"), "{text}");
}

#[no_mangle]
#[inline(never)]
extern "C" fn droiddbg_callee_one() -> u32 {
    std::hint::black_box(1)
}

#[no_mangle]
#[inline(never)]
extern "C" fn droiddbg_callee_two() -> u32 {
    std::hint::black_box(2)
}

/// Calls one twice and two once, directly, and `through` by its address.
#[no_mangle]
#[inline(never)]
extern "C" fn droiddbg_caller(through: extern "C" fn() -> u32) -> u32 {
    droiddbg_callee_one()
        .wrapping_add(droiddbg_callee_two())
        .wrapping_add(droiddbg_callee_one())
        .wrapping_add(through())
}

#[test]
fn what_a_function_calls_is_listed() {
    let mut mcp = Mcp::start("calls");
    let me = std::process::id();
    let through: extern "C" fn() -> u32 = std::hint::black_box(droiddbg_callee_two);
    assert_eq!(droiddbg_caller(through), 6);
    let caller = droiddbg_caller as *const () as usize as u64;
    // Any address inside the function will do.
    let calls = mcp.ok(
        "calls",
        json!({"pid": me, "address": format!("{:#x}", caller + 4)}),
    );
    assert!(
        calls.starts_with(&format!("droiddbg_caller at {caller:#x}, ")),
        "{calls}"
    );
    assert!(
        calls.contains("and makes 1 call through a register"),
        "{calls}"
    );
    let one = line_at(&calls, droiddbg_callee_one as *const () as usize as u64)
        .unwrap_or_else(|| panic!("{calls}"));
    assert!(
        one.contains("!droiddbg_callee_one  x2  first from 0x"),
        "{one}"
    );
    let two = line_at(&calls, droiddbg_callee_two as *const () as usize as u64)
        .unwrap_or_else(|| panic!("{calls}"));
    assert!(two.contains("!droiddbg_callee_two  first from"), "{two}");

    let (text, failed) = mcp.tool("calls", json!({"pid": me, "address": "0x10"}));
    assert!(failed && text.contains("is not mapped"), "{text}");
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
    // So does a place in a file: a library's first bytes say what it is,
    // and so do the ones just before its code, a page or more further on.
    let map = mcp.ok("memory_map", json!({"pid": pid, "filter": "libc"}));
    let libc = map
        .split_whitespace()
        .find_map(|word| word.rsplit('/').next().filter(|name| name.contains(".so")))
        .unwrap_or_else(|| panic!("{map}"));
    let head = mcp.ok(
        "read_memory",
        json!({"pid": pid, "address": format!("{libc}+0x0"), "length": 16}),
    );
    assert!(head.contains(".ELF"), "{head}");
    let (text, failed) = mcp.tool(
        "read_memory",
        json!({"pid": pid, "address": format!("{libc}+0xffffffffff"), "length": 16}),
    );
    assert!(failed && text.contains("nothing in memory"), "{text}");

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

#[test]
fn breakpoints_that_note_and_the_choice_of_signals() {
    let mut mcp = Mcp::start("notes");
    // A shell that keeps opening the same file.
    let child = Command::new("sh")
        .args(["-c", "while :; do read line < /proc/version; done"])
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn sh");
    thread::sleep(Duration::from_millis(100));
    let target = Target(child);
    let pid = target.pid();
    mcp.ok("attach", json!({"pid": pid}));

    // What is wrong with a rule is said at once, in words to act on.
    let (text, failed) = mcp.tool(
        "set_breakpoint",
        json!({"pid": pid, "address": "open", "condition": "arg0 =="}),
    );
    assert!(failed && text.contains("arg0 =="), "{text}");
    let (text, failed) = mcp.tool(
        "set_breakpoint",
        json!({"pid": pid, "address": "open", "returns": true}),
    );
    assert!(failed && text.contains("logs"), "{text}");
    assert!(mcp
        .ok("status", json!({"pid": pid}))
        .contains("0 breakpoints"));

    // Every opening of that file is noted, with what was asked of it and
    // what came of it, and the shell is never stopped.
    let set = mcp.ok(
        "set_breakpoint",
        json!({
            "pid": pid,
            "address": "open",
            "log": true,
            "condition": "str(arg0) endswith \"version\"",
            "capture": "str(arg0), arg1 & 3, caller",
            "returns": true,
        }),
    );
    assert!(set.contains("notes arrivals"), "{set}");
    assert!(set.contains("breakpoint_log"), "{set}");
    assert!(mcp.ok("resume", json!({"pid": pid})).contains("running"));
    let log = mcp.ok("breakpoint_log", json!({"pid": pid, "wait_ms": 500}));
    let lines: Vec<&str> = log.lines().collect();
    let arrival = lines
        .iter()
        .position(|line| line.contains(": str(arg0) = "))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(lines[arrival].starts_with(&format!("[{pid}] ")), "{log}");
    assert!(
        lines[arrival].contains("str(arg0) = \"/proc/version\", arg1 & 3 = 0, caller = 0x"),
        "{log}"
    );
    // The caller is named: it is code of the shell.
    assert!(lines[arrival].ends_with(')'), "{log}");
    // What the call returned follows it, under the same number: the
    // file's descriptor.
    let nth = hex_after(lines[arrival], "!open ").trim_end_matches(':');
    assert!(
        lines[arrival + 1].contains(&format!("!open {nth} returned ")),
        "{log}"
    );
    let returned = lines[arrival + 1].rsplit(' ').next().unwrap();
    assert!(returned.parse::<u32>().is_ok(), "{log}");
    assert!(log.contains("its condition held"), "{log}");
    assert!(mcp.ok("status", json!({"pid": pid})).starts_with("Running"));

    // Few lines, and only those asked for.
    let few = mcp.ok(
        "breakpoint_log",
        json!({"pid": pid, "wait_ms": 300, "max": 2, "filter": "returned"}),
    );
    assert!(few.contains("the last 2 shown"), "{few}");
    assert!(
        !few.contains("str(arg0)") || few.contains("notes str(arg0)"),
        "{few}"
    );

    // In its place, one that stops the first time its condition holds,
    // says what it noted, and removes itself.
    mcp.ok(
        "set_breakpoint",
        json!({
            "pid": pid,
            "address": "open",
            "condition": "str(arg0) contains \"proc\" && arg0 != 0",
            "capture": ["str(arg0)"],
            "limit": 1,
        }),
    );
    let stop = mcp.ok("wait_for_stop", json!({"pid": pid, "timeout_ms": 10_000}));
    assert!(stop.contains("breakpoint"), "{stop}");
    assert!(
        stop.contains("Noted: str(arg0) = \"/proc/version\""),
        "{stop}"
    );
    assert!(stop.contains("removed itself"), "{stop}");
    let status = mcp.ok("status", json!({"pid": pid}));
    assert!(status.contains("0 breakpoints"), "{status}");

    // The signals the shell is stopped for, and one more.
    assert!(
        status.contains("gets them: SIGILL (4), SIGABRT (6), SIGBUS (7), SIGFPE (8). Any other"),
        "{status}"
    );
    let (text, failed) = mcp.tool("signals", json!({"pid": pid, "stop": "SIGKILL"}));
    assert!(failed && text.contains("SIGKILL (9) cannot"), "{text}");
    let (text, failed) = mcp.tool("signals", json!({"pid": pid, "stop": "+usr1, segv"}));
    assert!(failed && text.contains("not both"), "{text}");
    let (text, failed) = mcp.tool("signals", json!({"pid": pid, "stop": "SIGNOPE"}));
    assert!(failed && text.contains("SIGNOPE is not a signal"), "{text}");
    let chosen = mcp.ok("signals", json!({"pid": pid, "stop": "+usr1, -SIGBUS"}));
    assert!(
        chosen.contains("gets them: SIGILL (4), SIGABRT (6), SIGFPE (8), SIGUSR1 (10). Any other"),
        "{chosen}"
    );
    assert_eq!(mcp.ok("signals", json!({"pid": pid})), chosen);

    // There is nothing to drop until the shell is stopped for a signal.
    let (text, failed) = mcp.tool("drop_signal", json!({"pid": pid}));
    assert!(
        failed && text.contains("not stopped for a signal"),
        "{text}"
    );
    mcp.ok("resume", json!({"pid": pid}));
    // SAFETY: kill has no preconditions.
    unsafe { libc::kill(pid, libc::SIGUSR1) };
    let stop = mcp.ok("wait_for_stop", json!({"pid": pid, "timeout_ms": 10_000}));
    assert!(stop.contains("stopped: SIGUSR1 (10)."), "{stop}");
    assert!(
        stop.contains(&format!("sent by process {}", std::process::id())),
        "{stop}"
    );
    assert!(stop.contains("drop_signal"), "{stop}");

    // Handed over it would end the shell; dropped, the shell runs on.
    let dropped = mcp.ok("drop_signal", json!({"pid": pid}));
    assert!(dropped.contains("SIGUSR1 (10) is forgotten"), "{dropped}");
    assert!(mcp.ok("status", json!({"pid": pid})).contains("paused"));
    mcp.ok("resume", json!({"pid": pid}));
    thread::sleep(Duration::from_millis(200));
    assert!(mcp.ok("status", json!({"pid": pid})).starts_with("Running"));
    assert!(mcp
        .ok("signals", json!({"pid": pid, "stop": "none"}))
        .starts_with("No signal stops the process"));
    mcp.ok("detach", json!({"pid": pid}));
}

/// The pid tracing `pid`, 0 if none.
fn tracer(pid: i32) -> i32 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn looks_but_does_not_break_unless_allowed() {
    let mut mcp = Mcp::with("guard", &[]);
    let target = Target::spawn();
    let pid = target.pid();

    // The tools that change the target are neither offered nor carried out.
    let list = mcp.rpc("tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"read_memory") && names.contains(&"attach"));
    assert!(!names.contains(&"write_memory") && !names.contains(&"set_register"));
    assert!(names.contains(&"signals") && !names.contains(&"drop_signal"));
    let (text, failed) = mcp.tool("drop_signal", json!({"pid": pid}));
    assert!(failed && text.contains("--allow-write"), "{text}");
    let map = mcp.ok("memory_map", json!({"pid": pid, "filter": "[stack]"}));
    let stack = map.lines().find(|line| line.contains("[stack]")).unwrap();
    let addr = format!("0x{}", stack.split('-').next().unwrap().trim());
    let before = mcp.ok(
        "read_memory",
        json!({"pid": pid, "address": addr, "length": 8}),
    );
    let (text, failed) = mcp.tool(
        "write_memory",
        json!({"pid": pid, "address": addr, "hex": "ff ff ff ff ff ff ff ff"}),
    );
    assert!(failed && text.contains("--allow-write"), "{text}");
    let (text, failed) = mcp.tool(
        "set_register",
        json!({"pid": pid, "name": "pc", "value": "0"}),
    );
    assert!(failed && text.contains("--allow-write"), "{text}");
    // A breakpoint that changes the call is a hook, and writes.
    let (text, failed) = mcp.tool(
        "set_breakpoint",
        json!({"pid": pid, "address": "0x1000", "set": "arg0 = 0"}),
    );
    assert!(failed && text.contains("--allow-write"), "{text}");
    assert_eq!(
        mcp.ok(
            "read_memory",
            json!({"pid": pid, "address": addr, "length": 8})
        ),
        before
    );

    // What the system stands on is not stopped.
    let (text, failed) = mcp.tool("attach", json!({"pid": 1}));
    assert!(failed && text.contains("--allow-system"), "{text}");
    assert_eq!(tracer(1), 0);
    let (text, failed) = mcp.tool("launch", json!({"package": "com.android.systemui"}));
    assert!(failed && text.contains("--allow-system"), "{text}");

    // An ordinary process is still there to be debugged.
    assert!(mcp.ok("attach", json!({"pid": pid})).contains("stopped"));
    mcp.ok("detach", json!({"pid": pid}));
}

#[test]
fn a_forgotten_process_is_let_go() {
    let mut mcp = Mcp::with("hold", &["--hold-seconds", "2"]);
    let target = Target::spawn();
    let pid = target.pid();

    // Tools called in time keep it stopped.
    mcp.ok("attach", json!({"pid": pid}));
    for _ in 0..3 {
        thread::sleep(Duration::from_millis(1200));
        assert!(!mcp.ok("status", json!({"pid": pid})).starts_with("Running"));
    }
    assert_ne!(tracer(pid), 0);

    // Silence does not.
    thread::sleep(Duration::from_millis(3500));
    assert_eq!(tracer(pid), 0);
    let (text, _) = mcp.tool("registers", json!({"pid": pid}));
    assert!(text.contains("left stopped for 2 seconds"), "{text}");
    // Said once, and the process can be taken up again.
    let again = mcp.ok("attach", json!({"pid": pid}));
    assert!(
        !again.contains("left stopped") && again.contains("stopped"),
        "{again}"
    );

    // A process that runs is not let go: it is not frozen.
    mcp.ok("resume", json!({"pid": pid}));
    thread::sleep(Duration::from_millis(3500));
    assert_ne!(tracer(pid), 0);
    assert!(mcp.ok("status", json!({"pid": pid})).starts_with("Running"));
    mcp.ok("detach", json!({"pid": pid}));
}

/// A server that waits for devices, in a home directory of its own, and
/// the line a device needs to find it.
fn listening(name: &str, options: &[&str]) -> (Mcp, String) {
    let home = std::env::temp_dir().join(format!("droiddbg-mcp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let line = Command::new(env!("CARGO_BIN_EXE_droiddbg-mcp"))
        .env("HOME", &home)
        .args(["--pair", &format!("127.0.0.1:{port}")])
        .output()
        .unwrap();
    assert!(line.status.success());
    let line = String::from_utf8(line.stdout).unwrap().trim().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_droiddbg-mcp"))
        .env("HOME", &home)
        .args(options)
        .args(["--listen", &port.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start droiddbg-mcp");
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let mcp = Mcp {
        child,
        stdin,
        stdout,
        next_id: 1,
    };
    (mcp, line)
}

#[test]
fn a_device_elsewhere_connects_in_and_is_held_back() {
    // The assistant's side allows everything; what counts is the device's.
    let (mut mcp, line) = listening("remote", &["--allow-write", "--allow-system"]);
    assert!(mcp.rpc("ping", json!({}))["result"].is_object());
    let pairing = Pairing::parse(&line).unwrap();
    let stop = Arc::new(RemoteStop::default());
    let device = {
        let (pairing, stop) = (pairing.clone(), stop.clone());
        thread::spawn(move || serve_remote(&pairing, Policy::LOOK, &stop))
    };
    let target = Target::spawn();
    let pid = target.pid();

    assert!(mcp
        .ok("list_processes", json!({"filter": "sh"}))
        .contains(&pid.to_string()));
    assert!(mcp.ok("attach", json!({"pid": pid})).contains("stopped"));
    assert_ne!(tracer(pid), 0);
    let map = mcp.ok("memory_map", json!({"pid": pid, "filter": "[stack]"}));
    let stack = map.lines().find(|line| line.contains("[stack]")).unwrap();
    let addr = format!("0x{}", stack.split('-').next().unwrap().trim());
    let (text, failed) = mcp.tool(
        "write_memory",
        json!({"pid": pid, "address": addr, "hex": "00"}),
    );
    assert!(
        failed && text.contains("switched off on the device"),
        "{text}"
    );
    // Nor is a signal kept from the program, which changes it as much.
    let (text, failed) = mcp.tool("drop_signal", json!({"pid": pid}));
    assert!(
        failed && text.contains("switched off on the device"),
        "{text}"
    );
    // Nor is a hook set, which changes the calls it is on.
    let (text, failed) = mcp.tool(
        "set_breakpoint",
        json!({"pid": pid, "address": "0x1000", "return_at_once": true}),
    );
    assert!(
        failed && text.contains("switched off on the device") && text.contains("hook"),
        "{text}"
    );
    let (text, failed) = mcp.tool("attach", json!({"pid": 1}));
    assert!(failed && text.contains("left alone"), "{text}");

    // The device going away lets the process go, and it can come back.
    stop.stop();
    device.join().unwrap().unwrap();
    for _ in 0..50 {
        if tracer(pid) == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(tracer(pid), 0);
    let stop = Arc::new(RemoteStop::default());
    let device = {
        let (pairing, stop) = (pairing.clone(), stop.clone());
        thread::spawn(move || serve_remote(&pairing, Policy::OPEN, &stop))
    };
    let (_, failed) = mcp.tool("registers", json!({"pid": pid}));
    assert!(failed);
    assert!(mcp.ok("attach", json!({"pid": pid})).contains("stopped"));
    // This time the device allowed writing.
    let before = mcp.ok(
        "read_memory",
        json!({"pid": pid, "address": addr, "length": 1}),
    );
    let byte = before.split_whitespace().nth(1).unwrap().to_string();
    mcp.ok(
        "write_memory",
        json!({"pid": pid, "address": addr, "hex": byte}),
    );
    mcp.ok("detach", json!({"pid": pid}));
    stop.stop();
    device.join().unwrap().unwrap();
}

#[test]
fn a_device_without_the_key_is_turned_away() {
    let (mut mcp, line) = listening("stranger", &[]);
    assert!(mcp.rpc("ping", json!({}))["result"].is_object());
    let addr = Pairing::parse(&line).unwrap().addr;
    let stranger = Pairing {
        addr,
        key: Key::generate().unwrap(),
    };
    let stop = RemoteStop::default();
    // A wrong key is not something to keep trying.
    let refused = serve_remote(&stranger, Policy::OPEN, &stop).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    let (text, failed) = mcp.tool("list_processes", json!({}));
    assert!(failed && text.contains("No device is connected"), "{text}");
}
