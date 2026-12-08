//! The tools offered to the assistant, and what each does with the daemon.
//!
//! Results are plain text laid out the way a debugger prints things,
//! because that is what a language model reads best. Addresses are taken
//! and given in hexadecimal; wherever an address is expected a function
//! name works too.

use std::fmt::Write as _;
use std::time::Duration;

use droiddbg_proto::{
    Command, ExitStatus, Instruction, MapRegion, Reply, StopInfo, StopReason, SymbolRef,
    WatchAccess,
};
use serde_json::{json, Value};

use crate::link::{Link, Transport};

type Outcome = Result<String, String>;

pub struct Server {
    transport: Transport,
    link: Option<Link>,
}

/// One tool: its name, what it is for, and its parameters as
/// `(name, type, description, required)`.
struct Tool {
    name: &'static str,
    about: &'static str,
    params: &'static [(&'static str, &'static str, &'static str, bool)],
}

const PID: (&str, &str, &str, bool) = ("pid", "integer", "Process id", true);
const TID: (&str, &str, &str, bool) = (
    "tid",
    "integer",
    "Thread id. Defaults to the thread that stopped last.",
    false,
);
const ADDRESS: &str =
    "Address as hex (\"0x7b2c4d1000\"), or a function name, optionally with an offset (\"malloc+0x10\")";

const TOOLS: &[Tool] = &[
    Tool {
        name: "list_processes",
        about: "List running processes with pid, memory use and name. Start here to find the pid of an app.",
        params: &[("filter", "string", "Only processes whose name or command line contains this", false)],
    },
    Tool {
        name: "memory_map",
        about: "Show the memory regions of a process: address range, permissions and the file behind each. Needs no attach.",
        params: &[PID, ("filter", "string", "Only regions whose path contains this", false)],
    },
    Tool {
        name: "read_memory",
        about: "Hex dump of process memory. Needs no attach.",
        params: &[PID, ("address", "string", ADDRESS, true), ("length", "integer", "Bytes to read, default 64, at most 4096", false)],
    },
    Tool {
        name: "write_memory",
        about: "Write bytes into process memory, including read-only code. Needs no attach. This changes the running program.",
        params: &[PID, ("address", "string", ADDRESS, true), ("hex", "string", "Bytes as hex, for example \"1f 20 03 d5\"", true)],
    },
    Tool {
        name: "search_memory",
        about: "Find a byte pattern or a text in process memory. Give exactly one of hex and text. Needs no attach.",
        params: &[
            PID,
            ("hex", "string", "Pattern as hex bytes", false),
            ("text", "string", "Pattern as UTF-8 text", false),
            ("writable_only", "boolean", "Search only writable memory (data, heap, stack)", false),
            ("max", "integer", "Most matches to return, default 50", false),
        ],
    },
    Tool {
        name: "disassemble",
        about: "Disassemble code. Without an address, shows the code around where the current thread is stopped. Needs no attach when an address is given.",
        params: &[
            PID,
            ("address", "string", ADDRESS, false),
            ("count", "integer", "Instructions to show, default 24", false),
            ("before", "integer", "Instructions to show before the address, default 0", false),
        ],
    },
    Tool {
        name: "find_symbols",
        about: "Find functions by name in every library the process has loaded. Needs no attach.",
        params: &[PID, ("query", "string", "Part of the name; Class::method finds C++ members", true), ("max", "integer", "Most results, default 40", false)],
    },
    Tool {
        name: "attach",
        about: "Attach the debugger to a process. This stops all its threads; it stays stopped until resume or detach. Required before registers, stepping, breakpoints and watchpoints.",
        params: &[PID],
    },
    Tool {
        name: "detach",
        about: "Detach from a process and let it run on. Removes all breakpoints and watchpoints.",
        params: &[PID],
    },
    Tool {
        name: "status",
        about: "State of an attached process: running or stopped and why, its threads, breakpoints and watchpoints.",
        params: &[PID],
    },
    Tool {
        name: "registers",
        about: "Registers of a stopped thread, with what each pointer points at.",
        params: &[PID, TID],
    },
    Tool {
        name: "set_register",
        about: "Change one register of a stopped thread. Setting pc or rip moves where the thread continues.",
        params: &[PID, ("name", "string", "Register name as the registers tool shows it", true), ("value", "string", "New value as hex, or a function name", true), TID],
    },
    Tool {
        name: "backtrace",
        about: "Call stack of a stopped thread, innermost frame first: who called the current function, and who called that.",
        params: &[PID, TID],
    },
    Tool {
        name: "stack",
        about: "The words on the stack of a stopped thread, from the stack pointer up, with return addresses and pointers named.",
        params: &[PID, TID, ("words", "integer", "How many 8-byte words, default 24", false)],
    },
    Tool {
        name: "step",
        about: "Execute one instruction and report where the thread is then. kind: \"into\" enters calls, \"over\" runs a call until it returns, \"out\" runs until the current function returns.",
        params: &[
            PID,
            ("kind", "string", "into (default), over or out", false),
            ("count", "integer", "How many steps, default 1, at most 200", false),
            TID,
            ("timeout_ms", "integer", "How long to wait for an over or out step to finish, default 5000", false),
        ],
    },
    Tool {
        name: "resume",
        about: "Let a stopped process run. With wait_ms, waits that long for it to stop again (at a breakpoint, watchpoint or signal) and reports the stop.",
        params: &[PID, ("wait_ms", "integer", "Wait this long for the next stop, default 0", false)],
    },
    Tool {
        name: "pause",
        about: "Stop a running process.",
        params: &[PID],
    },
    Tool {
        name: "run_to",
        about: "Run until any thread reaches an address, then stop there.",
        params: &[PID, ("address", "string", ADDRESS, true), ("timeout_ms", "integer", "How long to wait, default 5000", false)],
    },
    Tool {
        name: "wait_for_stop",
        about: "Wait for a running process to stop at a breakpoint, watchpoint or signal, or to exit.",
        params: &[PID, ("timeout_ms", "integer", "How long to wait, default 5000", false)],
    },
    Tool {
        name: "set_breakpoint",
        about: "Stop the process whenever any thread reaches this address. Works while it runs.",
        params: &[PID, ("address", "string", ADDRESS, true)],
    },
    Tool {
        name: "remove_breakpoint",
        about: "Remove a breakpoint.",
        params: &[PID, ("address", "string", ADDRESS, true)],
    },
    Tool {
        name: "set_watchpoint",
        about: "Stop the process when memory is written (or read). Answers the question: which code changes this value? At most 4 at a time.",
        params: &[
            PID,
            ("address", "string", "Address as hex; must be a multiple of length", true),
            ("length", "integer", "Bytes to watch: 1, 2, 4 or 8 (default 8)", false),
            ("access", "string", "write (default) or read_write", false),
        ],
    },
    Tool {
        name: "remove_watchpoint",
        about: "Remove a watchpoint.",
        params: &[PID, ("address", "string", "Address of the watchpoint", true)],
    },
];

/// The tool list in the shape `tools/list` returns.
pub fn definitions() -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .map(|tool| {
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            for (name, kind, about, needed) in tool.params {
                properties.insert(
                    (*name).to_string(),
                    json!({"type": kind, "description": about}),
                );
                if *needed {
                    required.push(*name);
                }
            }
            json!({
                "name": tool.name,
                "description": tool.about,
                "inputSchema": {"type": "object", "properties": properties, "required": required},
            })
        })
        .collect();
    json!(tools)
}

fn hex(value: u64) -> String {
    format!("{value:#x}")
}

fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

fn number(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a whole number")),
        Some(Value::String(s)) => parse_number(s)
            .map(Some)
            .ok_or_else(|| format!("{key} is not a number: {s}")),
        Some(_) => Err(format!("{key} must be a number")),
    }
}

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn pid(args: &Value) -> Result<i32, String> {
    number(args, "pid")?
        .map(|pid| pid as i32)
        .ok_or_else(|| "pid is required".to_string())
}

fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    let digits: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    let digits = digits.strip_prefix("0x").unwrap_or(&digits);
    if digits.is_empty() || digits.len() % 2 != 0 {
        return Err("hex needs an even number of digits".into());
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&digits[i..i + 2], 16)
                .map_err(|_| format!("not hex: {}", &digits[i..i + 2]))
        })
        .collect()
}

fn symbol_label(symbol: &SymbolRef) -> String {
    match symbol.offset {
        0 => format!("{}!{}", symbol.module, symbol.name),
        offset => format!("{}!{}+{offset:#x}", symbol.module, symbol.name),
    }
}

fn region_label(region: &MapRegion, addr: u64) -> String {
    let name = match region.path.rsplit('/').next() {
        Some(name) if !name.is_empty() => name,
        _ => "anonymous memory",
    };
    format!("{name}+{:#x}", addr - region.start + region.offset)
}

fn reason_text(stop: &StopInfo) -> String {
    match stop.reason {
        StopReason::Interrupt => "paused".into(),
        // Also how run_to, step over and step out end.
        StopReason::Trap => "arrived, step or run finished".into(),
        StopReason::Breakpoint => "breakpoint".into(),
        StopReason::Watchpoint => match stop.addr {
            Some(addr) => format!("watchpoint on {} was accessed", hex(addr)),
            None => "watchpoint".into(),
        },
        StopReason::Signal => format!("signal {}", stop.signal),
    }
}

fn exit_text(status: ExitStatus) -> String {
    match status {
        ExitStatus::Code(code) => format!("exited with code {code}"),
        ExitStatus::Signal(signal) => format!("was killed by signal {signal}"),
        ExitStatus::Unknown => "exited".into(),
    }
}

impl Server {
    pub fn new(transport: Transport) -> Self {
        Server {
            transport,
            link: None,
        }
    }

    fn link(&mut self) -> Result<&mut Link, String> {
        if self.link.is_none() {
            self.link = Some(Link::open(&self.transport)?);
        }
        Ok(self.link.as_mut().expect("just opened"))
    }

    /// Runs one tool. `Err` is a message for the assistant, not a crash.
    pub fn call(&mut self, name: &str, args: &Value) -> Outcome {
        match name {
            "list_processes" => self.list_processes(args),
            "memory_map" => self.memory_map(args),
            "read_memory" => self.read_memory(args),
            "write_memory" => self.write_memory(args),
            "search_memory" => self.search_memory(args),
            "disassemble" => self.disassemble(args),
            "find_symbols" => self.find_symbols(args),
            "attach" => self.attach(args),
            "detach" => self.detach(args),
            "status" => self.status(args),
            "registers" => self.registers(args),
            "set_register" => self.set_register(args),
            "backtrace" => self.backtrace(args),
            "stack" => self.stack(args),
            "step" => self.step(args),
            "resume" => self.resume(args),
            "pause" => self.pause(args),
            "run_to" => self.run_to(args),
            "wait_for_stop" => self.wait_for_stop(args),
            "set_breakpoint" | "remove_breakpoint" => self.breakpoint(name, args),
            "set_watchpoint" | "remove_watchpoint" => self.watchpoint(name, args),
            other => Err(format!("there is no tool called {other}")),
        }
    }

    fn ask(&mut self, cmd: Command) -> Result<Reply, String> {
        Ok(self.link()?.call(cmd, &[])?.0)
    }

    /// Turns what the assistant gave as an address into one.
    fn address(&mut self, pid: i32, value: Option<&Value>) -> Result<u64, String> {
        let given = match value {
            Some(Value::Number(n)) => return n.as_u64().ok_or("address must be positive".into()),
            Some(Value::String(s)) => s.trim(),
            _ => return Err("an address is required".into()),
        };
        if let Some(addr) = parse_number(given) {
            return Ok(addr);
        }
        let (name, offset) = match given.rsplit_once('+') {
            Some((name, offset)) => (
                name.trim(),
                parse_number(offset).ok_or_else(|| format!("bad offset in {given}"))?,
            ),
            None => (given, 0),
        };
        let name = name.rsplit('!').next().unwrap_or(name);
        let Reply::Symbols { symbols, .. } = self.ask(Command::FindSymbols {
            pid,
            query: name.to_string(),
            max: 200,
        })?
        else {
            return Err("unexpected reply".into());
        };
        symbols
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.addr + offset)
            .ok_or_else(|| format!("no function is called exactly {name}; try find_symbols"))
    }

    /// Names addresses: the function when a symbol covers it, otherwise
    /// the file and offset, or nothing for what is not mapped.
    fn locate(&mut self, pid: i32, addrs: &[u64]) -> Result<Vec<Option<String>>, String> {
        let Reply::Names { names } = self.ask(Command::Symbolize {
            pid,
            addrs: addrs.to_vec(),
        })?
        else {
            return Err("unexpected reply".into());
        };
        let Reply::Maps { regions } = self.ask(Command::Maps { pid })? else {
            return Err("unexpected reply".into());
        };
        Ok(addrs
            .iter()
            .zip(names)
            .map(|(&addr, symbol)| match symbol {
                Some(symbol) => Some(symbol_label(&symbol)),
                None => regions
                    .iter()
                    .find(|r| (r.start..r.end).contains(&addr))
                    .map(|r| region_label(r, addr)),
            })
            .collect())
    }

    fn tid(&mut self, pid: i32, args: &Value) -> Result<i32, String> {
        if let Some(tid) = number(args, "tid")? {
            return Ok(tid as i32);
        }
        let known = self.link()?.targets.get(&pid).map(|t| t.tid).unwrap_or(0);
        Ok(if known != 0 { known } else { pid })
    }

    /// One line on where a thread stopped, and the instruction it is at.
    fn describe_stop(&mut self, pid: i32, stop: &StopInfo) -> Outcome {
        let place = self.locate(pid, &[stop.pc])?.remove(0);
        let mut out = format!(
            "Thread {} stopped: {}.\npc = {}",
            stop.tid,
            reason_text(stop),
            hex(stop.pc)
        );
        if let Some(place) = place {
            let _ = write!(out, "  ({place})");
        }
        if let Ok(Reply::Instructions { instructions }) = self.ask(Command::Disasm {
            pid,
            addr: stop.pc,
            before: 0,
            count: 1,
        }) {
            if let Some(insn) = instructions.first() {
                let _ = write!(out, "\nnext instruction: {}", insn.text);
            }
        }
        if stop.reason == StopReason::Watchpoint {
            out.push_str(
                "\nThe access has already happened. The instruction that made it is the one before pc, \
                 or the one at pc if that is a repeated string instruction still under way.",
            );
        }
        Ok(out)
    }

    /// Reports the stop or exit that has arrived for `pid`, if any.
    fn report(&mut self, pid: i32) -> Result<Option<String>, String> {
        let target = self.link()?.targets.entry(pid).or_default();
        if !std::mem::take(&mut target.unseen) {
            return Ok(None);
        }
        if let Some(status) = target.exited {
            self.link()?.targets.remove(&pid);
            return Ok(Some(format!("Process {pid} {}.", exit_text(status))));
        }
        match target.stop.clone() {
            Some(stop) => self.describe_stop(pid, &stop).map(Some),
            None => Ok(None),
        }
    }

    fn list_processes(&mut self, args: &Value) -> Outcome {
        let Reply::Processes { mut processes } = self.ask(Command::ListProcesses {})? else {
            return Err("unexpected reply".into());
        };
        if let Some(filter) = text(args, "filter") {
            let filter = filter.to_lowercase();
            processes.retain(|p| {
                p.name.to_lowercase().contains(&filter)
                    || p.cmdline.to_lowercase().contains(&filter)
            });
        }
        // Kernel threads have no memory and cannot be debugged.
        processes.retain(|p| p.rss_kb > 0);
        processes.sort_by_key(|p| std::cmp::Reverse(p.rss_kb));
        let mut out = format!(
            "{} processes\n   PID    UID   MEM(MB)  NAME\n",
            processes.len()
        );
        for p in processes.iter().take(200) {
            let name = if p.cmdline.is_empty() {
                &p.name
            } else {
                &p.cmdline
            };
            let _ = writeln!(
                out,
                "{:6} {:6} {:9.1}  {name}",
                p.pid,
                p.uid,
                p.rss_kb as f64 / 1024.0
            );
        }
        if processes.len() > 200 {
            out.push_str("(more not shown; use filter)\n");
        }
        Ok(out)
    }

    fn memory_map(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let Reply::Maps { mut regions } = self.ask(Command::Maps { pid })? else {
            return Err("unexpected reply".into());
        };
        let total = regions.len();
        if let Some(filter) = text(args, "filter") {
            regions.retain(|r| r.path.contains(filter));
        }
        let mut out = format!("{} of {total} regions\n", regions.len());
        for r in regions.iter().take(400) {
            let _ = writeln!(
                out,
                "{:012x}-{:012x} {} {:>9} {}",
                r.start,
                r.end,
                r.perms,
                format!("{}K", r.len() / 1024),
                r.path
            );
        }
        if regions.len() > 400 {
            out.push_str("(more not shown; use filter)\n");
        }
        Ok(out)
    }

    fn read_memory(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let len = number(args, "length")?.unwrap_or(64).clamp(1, 4096) as u32;
        let (_, data) = self
            .link()?
            .call(Command::ReadMem { pid, addr, len }, &[])?;
        let mut out = String::new();
        for (row, chunk) in data.chunks(16).enumerate() {
            let _ = write!(out, "{:012x}  ", addr + row as u64 * 16);
            for i in 0..16 {
                match chunk.get(i) {
                    Some(byte) => {
                        let _ = write!(out, "{byte:02x} ");
                    }
                    None => out.push_str("   "),
                }
            }
            out.push(' ');
            for &byte in chunk {
                out.push(if (0x20..0x7f).contains(&byte) {
                    byte as char
                } else {
                    '.'
                });
            }
            out.push('\n');
        }
        if data.len() < len as usize {
            let _ = writeln!(out, "(only {} bytes are mapped here)", data.len());
        }
        Ok(out)
    }

    fn write_memory(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let bytes = parse_hex_bytes(text(args, "hex").ok_or("hex is required")?)?;
        match self
            .link()?
            .call(Command::WriteMem { pid, addr }, &bytes)?
            .0
        {
            Reply::Written { len } => Ok(format!("Wrote {len} bytes at {}.", hex(addr))),
            _ => Err("unexpected reply".into()),
        }
    }

    fn search_memory(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let pattern = match (text(args, "hex"), text(args, "text")) {
            (Some(hex), None) => parse_hex_bytes(hex)?,
            (None, Some(text)) => text.as_bytes().to_vec(),
            _ => return Err("give exactly one of hex and text".into()),
        };
        let max = number(args, "max")?.unwrap_or(50).clamp(1, 1000) as u32;
        let cmd = Command::Scan {
            pid,
            writable_only: args
                .get("writable_only")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            max_matches: max,
        };
        let Reply::Matches { addrs, truncated } = self.link()?.call(cmd, &pattern)?.0 else {
            return Err("unexpected reply".into());
        };
        let places = self.locate(pid, &addrs)?;
        let mut out = format!(
            "{} match{}{}\n",
            addrs.len(),
            if addrs.len() == 1 { "" } else { "es" },
            if truncated { " (there are more)" } else { "" }
        );
        for (addr, place) in addrs.iter().zip(places) {
            let _ = writeln!(out, "{}  {}", hex(*addr), place.unwrap_or_default());
        }
        Ok(out)
    }

    fn listing(&mut self, pid: i32, addr: u64, before: u32, count: u32) -> Outcome {
        let cmd = Command::Disasm {
            pid,
            addr,
            before,
            count,
        };
        let (reply, bytes) = self.link()?.call(cmd, &[])?;
        let Reply::Instructions { instructions } = reply else {
            return Err("unexpected reply".into());
        };
        let pc = self
            .link()?
            .targets
            .get(&pid)
            .and_then(|t| t.stop.as_ref())
            .map(|s| s.pc);
        let breakpoints = match self.ask(Command::Breakpoints { pid }) {
            Ok(Reply::Breakpoints { addrs }) => addrs,
            _ => Vec::new(),
        };
        let mut out = String::new();
        let mut offset = 0usize;
        let mut module = String::new();
        for insn in &instructions {
            let Instruction {
                addr,
                len,
                text,
                symbol,
                target_symbol,
                ..
            } = insn;
            if let Some(symbol) = symbol {
                if symbol.module != module {
                    module = symbol.module.clone();
                    let _ = writeln!(out, "; {module}");
                }
                if symbol.offset == 0 {
                    let _ = writeln!(out, "{}:", symbol.name);
                }
            }
            let mark = match (pc == Some(*addr), breakpoints.contains(addr)) {
                (true, true) => "=>*",
                (true, false) => "=> ",
                (false, true) => "  *",
                (false, false) => "   ",
            };
            let raw: String = bytes[offset..offset + *len as usize]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            offset += *len as usize;
            let _ = write!(out, "{mark} {addr:012x}  {raw:<16}  {text}");
            if let Some(target) = target_symbol {
                let _ = write!(out, "    ; {}", symbol_label(target));
            }
            out.push('\n');
        }
        if pc.is_some() || !breakpoints.is_empty() {
            out.push_str("(=> is where the thread is, * is a breakpoint)\n");
        }
        Ok(out)
    }

    fn disassemble(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let count = number(args, "count")?.unwrap_or(24).clamp(1, 400) as u32;
        let (addr, before) = match args.get("address") {
            Some(value) if !value.is_null() => (
                self.address(pid, Some(value))?,
                number(args, "before")?.unwrap_or(0).min(200) as u32,
            ),
            _ => {
                let tid = self.tid(pid, args)?;
                let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid })? else {
                    return Err("unexpected reply".into());
                };
                (
                    regs.pc,
                    number(args, "before")?.unwrap_or(6).min(200) as u32,
                )
            }
        };
        self.listing(pid, addr, before, count)
    }

    fn find_symbols(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let query = text(args, "query").ok_or("query is required")?.to_string();
        let max = number(args, "max")?.unwrap_or(40).clamp(1, 500) as u32;
        let Reply::Symbols { symbols, truncated } =
            self.ask(Command::FindSymbols { pid, query, max })?
        else {
            return Err("unexpected reply".into());
        };
        let mut out = format!(
            "{} symbol{}{}\n",
            symbols.len(),
            if symbols.len() == 1 { "" } else { "s" },
            if truncated {
                " (there are more; narrow the query)"
            } else {
                ""
            }
        );
        for s in symbols {
            let _ = writeln!(
                out,
                "{}  {:>6}  {}!{}",
                hex(s.addr),
                s.size,
                s.module,
                s.name
            );
        }
        Ok(out)
    }

    fn attach(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let Reply::Threads { threads } = self.ask(Command::Attach { pid })? else {
            return Err("unexpected reply".into());
        };
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid: pid })? else {
            return Err("unexpected reply".into());
        };
        let stop = StopInfo {
            tid: pid,
            reason: StopReason::Interrupt,
            signal: 0,
            pc: regs.pc,
            addr: None,
        };
        let target = self.link()?.targets.entry(pid).or_default();
        *target = Default::default();
        target.tid = pid;
        target.stop = Some(stop.clone());
        let place = self.describe_stop(pid, &stop)?;
        Ok(format!(
            "Attached to {pid} ({} thread{}, {}). The process is now stopped.\n{place}",
            threads.len(),
            if threads.len() == 1 { "" } else { "s" },
            regs.arch
        ))
    }

    fn detach(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        self.ask(Command::Detach { pid })?;
        self.link()?.targets.remove(&pid);
        Ok(format!(
            "Detached from {pid}; it is running on its own again."
        ))
    }

    fn status(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        // Take in anything that happened since the last call.
        self.link()?.wait(pid, Duration::ZERO);
        if let Some(text) = self.report(pid)? {
            if !self.link()?.targets.contains_key(&pid) {
                return Ok(text);
            }
        }
        let Reply::Threads { threads } = self.ask(Command::Threads { pid })? else {
            return Err("unexpected reply".into());
        };
        let stopped = threads.iter().all(|t| t.stopped);
        let mut out = String::new();
        let last = self.link()?.targets.get(&pid).and_then(|t| t.stop.clone());
        match (stopped, last) {
            (true, Some(stop)) => out.push_str(&self.describe_stop(pid, &stop)?),
            (true, None) => out.push_str("Stopped."),
            (false, _) => out.push_str("Running."),
        }
        let _ = write!(out, "\n\n{} threads:", threads.len());
        for t in threads.iter().take(64) {
            let _ = write!(out, " {}", t.tid);
            if !t.name.is_empty() {
                let _ = write!(out, "({})", t.name);
            }
        }
        if threads.len() > 64 {
            out.push_str(" ...");
        }
        if let Reply::Breakpoints { addrs } = self.ask(Command::Breakpoints { pid })? {
            let places = self.locate(pid, &addrs)?;
            let _ = write!(out, "\n\n{} breakpoints", addrs.len());
            for (addr, place) in addrs.iter().zip(places) {
                let _ = write!(out, "\n  {}  {}", hex(*addr), place.unwrap_or_default());
            }
        }
        if let Reply::Watchpoints { watchpoints } = self.ask(Command::Watchpoints { pid })? {
            let _ = write!(out, "\n\n{} watchpoints", watchpoints.len());
            for w in watchpoints {
                let access = match w.access {
                    WatchAccess::Write => "write",
                    WatchAccess::ReadWrite => "read or write",
                };
                let _ = write!(out, "\n  {}  {} bytes, on {access}", hex(w.addr), w.len);
            }
        }
        Ok(out)
    }

    fn registers(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid })? else {
            return Err("unexpected reply".into());
        };
        let values: Vec<u64> = regs.values.iter().map(|r| r.value).collect();
        let places = self.locate(pid, &values)?;
        let mut out = format!("Thread {tid}, {}\n", regs.arch);
        for (register, place) in regs.values.iter().zip(places) {
            let _ = write!(out, "{:>8} = {:#018x}", register.name, register.value);
            // Small numbers that happen to be mapped low are not worth naming.
            if let Some(place) = place.filter(|_| register.value > 0xffff) {
                let _ = write!(out, "  -> {place}");
            }
            out.push('\n');
        }
        Ok(out)
    }

    fn set_register(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let name = text(args, "name").ok_or("name is required")?.to_string();
        let value = self.address(pid, args.get("value"))?;
        let Reply::Regs { regs } = self.ask(Command::SetReg {
            pid,
            tid,
            name: name.clone(),
            value,
        })?
        else {
            return Err("unexpected reply".into());
        };
        if let Some(stop) = self
            .link()?
            .targets
            .get_mut(&pid)
            .and_then(|t| t.stop.as_mut())
        {
            if stop.tid == tid {
                stop.pc = regs.pc;
            }
        }
        Ok(format!("{name} of thread {tid} is now {}.", hex(value)))
    }

    fn backtrace(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let Reply::Frames { frames } = self.ask(Command::Backtrace { pid, tid, max: 64 })? else {
            return Err("unexpected reply".into());
        };
        let pcs: Vec<u64> = frames.iter().map(|f| f.pc).collect();
        let places = self.locate(pid, &pcs)?;
        let mut out = format!("Thread {tid}, {} frames, innermost first\n", frames.len());
        for (index, (frame, place)) in frames.iter().zip(places).enumerate() {
            let _ = writeln!(
                out,
                "#{index:<2} {:#014x}  {}",
                frame.pc,
                place.unwrap_or_else(|| "?".into())
            );
        }
        if frames.len() == 1 {
            out.push_str(
                "(only the current frame could be found: this code keeps no frame pointers)\n",
            );
        }
        Ok(out)
    }

    fn stack(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let words = number(args, "words")?.unwrap_or(24).clamp(1, 256);
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid })? else {
            return Err("unexpected reply".into());
        };
        let cmd = Command::ReadMem {
            pid,
            addr: regs.sp,
            len: (words * 8) as u32,
        };
        let (_, data) = self.link()?.call(cmd, &[])?;
        let values: Vec<u64> = data
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().expect("8 bytes")))
            .collect();
        let places = self.locate(pid, &values)?;
        let mut out = format!("Thread {tid}, sp = {}\n", hex(regs.sp));
        for (index, (value, place)) in values.iter().zip(places).enumerate() {
            let _ = write!(out, "sp+{:#05x}  {value:#018x}", index * 8);
            if let Some(place) = place.filter(|_| *value > 0xffff) {
                let _ = write!(out, "  -> {place}");
            }
            out.push('\n');
        }
        Ok(out)
    }

    /// Forgets the stop a target was at, now that it is moving.
    fn set_running(&mut self, pid: i32) -> Result<(), String> {
        let target = self.link()?.targets.entry(pid).or_default();
        target.stop = None;
        target.unseen = false;
        Ok(())
    }

    fn await_stop(&mut self, pid: i32, timeout: Duration) -> Outcome {
        if self.link()?.wait(pid, timeout) {
            if let Some(text) = self.report(pid)? {
                return Ok(text);
            }
        }
        Ok(format!(
            "Process {pid} is still running after {} ms. Use wait_for_stop to keep waiting, or pause to stop it.",
            timeout.as_millis()
        ))
    }

    fn step(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let kind = text(args, "kind").unwrap_or("into");
        let count = number(args, "count")?.unwrap_or(1).clamp(1, 200);
        let timeout = Duration::from_millis(number(args, "timeout_ms")?.unwrap_or(5000));
        let mut last = String::new();
        for done in 0..count {
            let cmd = match kind {
                "into" => Command::Step { pid, tid },
                "over" => Command::StepOver { pid, tid },
                "out" => Command::StepOut { pid, tid },
                other => return Err(format!("kind must be into, over or out, not {other}")),
            };
            self.set_running(pid)?;
            match self.ask(cmd)? {
                Reply::Stopped { stop } => {
                    let target = self.link()?.targets.entry(pid).or_default();
                    target.tid = stop.tid;
                    target.stop = Some(stop.clone());
                    let ended_early = stop.reason != StopReason::Trap;
                    last = self.describe_stop(pid, &stop)?;
                    if ended_early {
                        break;
                    }
                }
                _ => {
                    last = self.await_stop(pid, timeout)?;
                    let stopped_by_step = self
                        .link()?
                        .targets
                        .get(&pid)
                        .and_then(|t| t.stop.as_ref())
                        .is_some_and(|s| s.reason == StopReason::Trap && s.tid == tid);
                    if !stopped_by_step {
                        if done + 1 < count {
                            let _ = write!(last, "\n(stopped after {} of {count} steps)", done + 1);
                        }
                        break;
                    }
                }
            }
        }
        Ok(last)
    }

    fn resume(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let wait = number(args, "wait_ms")?.unwrap_or(0);
        self.set_running(pid)?;
        self.ask(Command::Continue { pid })?;
        if wait == 0 {
            return Ok(format!("Process {pid} is running."));
        }
        self.await_stop(pid, Duration::from_millis(wait))
    }

    fn pause(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        self.ask(Command::Interrupt { pid })?;
        // A stop that got in just before the pause is the more interesting one.
        self.link()?.wait(pid, Duration::ZERO);
        if let Some(text) = self.report(pid)? {
            return Ok(text);
        }
        let tid = self.tid(pid, args)?;
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid })? else {
            return Err("unexpected reply".into());
        };
        let stop = StopInfo {
            tid,
            reason: StopReason::Interrupt,
            signal: 0,
            pc: regs.pc,
            addr: None,
        };
        self.link()?.targets.entry(pid).or_default().stop = Some(stop.clone());
        self.describe_stop(pid, &stop)
    }

    fn run_to(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let timeout = Duration::from_millis(number(args, "timeout_ms")?.unwrap_or(5000));
        self.set_running(pid)?;
        self.ask(Command::RunTo { pid, addr })?;
        self.await_stop(pid, timeout)
    }

    fn wait_for_stop(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let timeout = Duration::from_millis(number(args, "timeout_ms")?.unwrap_or(5000));
        self.await_stop(pid, timeout)
    }

    fn breakpoint(&mut self, tool: &str, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let set = tool == "set_breakpoint";
        let cmd = if set {
            Command::SetBreakpoint { pid, addr }
        } else {
            Command::RemoveBreakpoint { pid, addr }
        };
        let Reply::Breakpoints { addrs } = self.ask(cmd)? else {
            return Err("unexpected reply".into());
        };
        let place = self.locate(pid, &[addr])?.remove(0).unwrap_or_default();
        Ok(format!(
            "Breakpoint {} at {} {place}. {} set in total.",
            if set { "set" } else { "removed" },
            hex(addr),
            addrs.len()
        ))
    }

    fn watchpoint(&mut self, tool: &str, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let cmd = if tool == "set_watchpoint" {
            let access = match text(args, "access").unwrap_or("write") {
                "write" => WatchAccess::Write,
                "read_write" => WatchAccess::ReadWrite,
                other => return Err(format!("access must be write or read_write, not {other}")),
            };
            Command::SetWatchpoint {
                pid,
                addr,
                len: number(args, "length")?.unwrap_or(8).min(255) as u8,
                access,
            }
        } else {
            Command::RemoveWatchpoint { pid, addr }
        };
        let Reply::Watchpoints { watchpoints } = self.ask(cmd)? else {
            return Err("unexpected reply".into());
        };
        Ok(format!(
            "Watchpoint {} at {}. {} set in total.",
            if tool == "set_watchpoint" {
                "set"
            } else {
                "removed"
            },
            hex(addr),
            watchpoints.len()
        ))
    }
}
