//! The tools offered to the assistant, and what each does with the daemon.
//!
//! Results are plain text laid out the way a debugger prints things,
//! because that is what a language model reads best. Addresses are taken
//! and given in hexadecimal; wherever an address is expected a function
//! name works too.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use droiddbg_proto::{
    dump::{self, read_stretch},
    guard::{kept, KEPT_PACKAGES},
    signal,
    signature::Signature,
    BreakRule, BreakpointInfo, Captured, CodeMode, Command, ComparedCode, ExitStatus, HitRecord,
    ImportSlot, Instruction, InstructionKind, MapRegion, Patch, RefKind, Refers, Reply, ScanFilter,
    StopInfo, StopReason, SymbolRef, SymbolType, SyscallRecord, ValueKind, WatchAccess,
    MAX_CAPTURES,
};
use serde_json::{json, Value};

use crate::link::{Link, Transport};

type Outcome = Result<String, String>;

/// What the assistant is kept from doing unless the person who started the
/// server allowed it. An assistant can be wrong, and the daemon behind this
/// server usually runs as root.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Guard {
    /// Memory and registers may be changed.
    pub write: bool,
    /// Processes the system itself depends on may be stopped and changed.
    pub system: bool,
    /// How long a process may stay stopped with no tool called before it is
    /// let go; never if `None`.
    pub hold: Option<Duration>,
}

impl Default for Guard {
    fn default() -> Self {
        Guard {
            write: false,
            system: false,
            hold: Some(Duration::from_secs(60)),
        }
    }
}

/// The tools that change the program being looked at.
const WRITE_TOOLS: &[&str] = &["write_memory", "set_register", "drop_signal"];

pub struct Server {
    transport: Transport,
    link: Option<Link>,
    guard: Guard,
    /// Since when each stopped process has been waiting for a tool call.
    held: HashMap<i32, Instant>,
    /// What happened between tool calls, told with the next answer.
    notices: Vec<String>,
    /// The one directory dumps are saved in, on this machine.
    dumps: PathBuf,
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
    "Address as hex (\"0x7b2c4d1000\"), a function name, optionally with an offset (\"malloc+0x10\"), or a place in a file as the tools print it (\"libgame.so+0x2010\"), which stays right when the program is started again";
const CONDITION: &str =
    "Count only the arrivals for which this holds, for example \"arg0 == 3\", \"x2 > 0x100 && tid == 4711\" or \"str(arg1) contains \\\"config\\\"\". An expression is worked out against the thread that arrived, from: registers by the names the registers tool shows (also w0 to w30 for the low halves, lr, fp); arg0 to arg15, the arguments of the function whose first instruction the breakpoint is on; ret, the register a function returns its value in; caller, the address the function returns to; tid; numbers, decimal or 0x hex; memory, as [address] for a pointer-sized word or u8[address], u16[..], u32[..], u64[..], i8[..], i16[..], i32[..], i64[..] for that width; str(address), the C text there, and wstr(address) for UTF-16; u8(value) to i64(value) to cut a value to that width; the operators + - * / % & | ^ << >> ~ ! == != < <= > >= && ||, comparing as signed 64-bit numbers; and for texts == != contains startswith endswith against a text in double quotes. An arrival whose condition cannot be worked out, such as one that reads through a null pointer, is let by and counted as failed, which status shows";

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
        about: "Find bytes or a text in process memory. Give exactly one of hex and text. In hex, ?? leaves a byte open, which makes it a signature: it finds the same code again in another build of the program, where the addresses inside the instructions have changed and the instructions have not. To make one, take the bytes of a function's first instructions from disassemble and leave open the bytes that hold addresses and offsets. With module only that file's memory is searched, which is also far quicker. Needs no attach.",
        params: &[
            PID,
            ("hex", "string", "Bytes as hex, for example \"fd 7b bf a9\". ?? stands for any byte, and ? in place of one digit for any half of one: \"fd 7b ?? a9 ?? ?? 00 9?\". At least one byte must be given whole", false),
            ("text", "string", "Pattern as UTF-8 text", false),
            ("module", "string", "Search only the memory of the file whose path contains this, for example \"libgame.so\"", false),
            ("address", "string", "Start of a range to search, instead of module", false),
            ("length", "integer", "Bytes to search from address", false),
            ("writable_only", "boolean", "Search only writable memory (data, heap, stack)", false),
            ("max", "integer", "Most matches to return, default 50", false),
        ],
    },
    Tool {
        name: "dump_memory",
        about: "Save process memory to a file on the machine this server runs on, for a disassembler or hex editor. Memory that cannot be read is saved as zeros, and the answer says how much. Needs no attach.",
        params: &[
            PID,
            ("address", "string", ADDRESS, true),
            ("length", "integer", "Bytes to save, at most 1 GiB", true),
        ],
    },
    Tool {
        name: "dump_module",
        about: "Save a loaded library or program as an ELF file again, built from memory: each part the loader mapped is put back where the file has it, as it is in memory now. A library that unpacks or decrypts its code as it loads is saved unpacked, which its file on disk is not, and a patch made in memory is in it. The file has program headers and no section headers, which Ghidra, IDA and radare2 read; its exported functions are still named through its table of dynamic links. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "The file, by part of its path, such as \"libgame.so\"", false),
            ("address", "string", "Instead of module: any address inside the library. This also finds a library an app loads straight out of its APK", false),
        ],
    },
    Tool {
        name: "find_dex",
        about: "Find the files of Java code (dex) the process has in memory, also ones an app unpacked or decrypted at run time and never kept on disk, and with save, save them to files on the machine this server runs on for a tool such as jadx. Each line gives the address, the size, the format version and the memory it lies in. Needs no attach.",
        params: &[
            PID,
            ("save", "boolean", "Save what is listed to files. Without address or filter the system's own are left out", false),
            ("address", "string", "Only the dex at this address", false),
            ("filter", "string", "Only dex whose memory's path contains this; \"anon\" for memory that is no file, where unpacked code usually is", false),
        ],
    },
    Tool {
        name: "changed_code",
        about: "Compare the code of every loaded library with its file on the device, to find what was changed in memory after loading: inline hooks (as Frida, Dobby or Substrate write them), patches, and libraries that unpacked or decrypted their code. Each change shows the bytes the file has and the bytes now, what the new code does and where it leads. Also lists executable memory that is no file: code made at run time by a JIT, a hook or an unpacker. Breakpoints of this debugger are not counted; changes made with write_memory are marked. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "Only the files whose path contains this, which is much quicker", false),
            ("max", "integer", "Most changes to list, default 50", false),
        ],
    },
    Tool {
        name: "jni_methods",
        about: "Find which native functions carry out an app's Java native methods: the tables a library hands to RegisterNatives (found by their look in its data, so also when the library names no functions at all, as obfuscated ones do), and functions named after their method (Java_com_example_Foo_bar). Each line gives the Java method with its signature and the function's address, ready for set_breakpoint. Tables a library builds only while running are not found. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "Only the files whose path contains this; left out, the app's own libraries", false),
        ],
    },
    Tool {
        name: "imports",
        about: "Show what a library or program takes from other files: each slot of its import table (GOT) the loader filled with an address, the name it was looked up by, and where the slot leads now. A slot that leads somewhere other than its name says, or into memory that is no file, was redirected after loading, which is how hooks on imports work and which changed_code does not see, as slots are data. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "The file, by part of its path, such as \"libgame.so\"", true),
            ("all", "boolean", "List every slot, not only those that lead elsewhere", false),
            ("filter", "string", "Only names that contain this", false),
        ],
    },
    Tool {
        name: "functions",
        about: "List the functions of a library or program: those its symbols name and those only its unwind table knows of, so also every function of a library stripped of its names, where find_symbols finds nothing. Each line gives the address, ready for disassemble, decompile or set_breakpoint, the size and the name if there is one. Sorted by size, the largest first, it shows where most of a stripped library's work is. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "The file, by part of its path, such as \"libgame.so\"", true),
            ("filter", "string", "Only names that contain this", false),
            ("unnamed", "boolean", "Only the functions no symbol names", false),
            ("sort", "string", "address (default) or size, the largest first", false),
            ("max", "integer", "Most functions to list, default 200", false),
        ],
    },
    Tool {
        name: "calls",
        about: "List what a function calls: every function it calls directly, with its name, how often and from where first, the jumps that leave it for another function, and the calls it makes through a register, whose target is known only while it runs (set a breakpoint there to see it). The whole function is read, from where its file says it starts to where it ends; find_references gives the other direction, who calls it. Needs no attach.",
        params: &[
            PID,
            ("address", "string", "Any address in the function, or its name", true),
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
            ("mode", "string", "Only for a 32-bit ARM process: arm or thumb, the encoding to read the bytes as. Left out, an odd address means thumb; otherwise what the thread stopped there runs, the function's symbol or the look of the bytes decides. In such a process registers are r0 to r12, sp, lr, pc and cpsr, and an odd address given for a breakpoint means Thumb code", false),
        ],
    },
    Tool {
        name: "find_symbols",
        about: "Find functions and variables by name in every library the process has loaded. Each line gives the address, the size in bytes, func or data, and the name. Needs no attach.",
        params: &[
            PID,
            ("query", "string", "Part of the name; Class::method finds C++ members", true),
            ("max", "integer", "Most results, default 40", false),
            ("kind", "string", "function or data, to list only those", false),
        ],
    },
    Tool {
        name: "attach",
        about: "Attach the debugger to a process. This stops all its threads; it stays stopped until resume or detach. Required before registers, stepping, breakpoints and watchpoints.",
        params: &[PID],
    },
    Tool {
        name: "launch",
        about: "Start an Android app afresh, stopped before it has run any code of its own, and attached as after attach. Stops the app first if it is running. Returns the process id to use from then on. Set breakpoints, then resume.",
        params: &[("package", "string", "The app's package name, such as com.example.app", true)],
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
        params: &[PID, TID, ("words", "integer", "How many words, of 8 bytes or 4 in a 32-bit process, default 24", false)],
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
        about: "Stop the process whenever any thread reaches this address. Works while it runs. With condition it stops only when that holds. With log it does not stop at all: each arrival is noted, with the values named in capture, and the process runs on; read the notes with breakpoint_log. To follow every call of a function with its arguments and result, put it on the function with log, capture (\"arg0, arg1, str(arg2)\") and returns. As a hook it changes the call instead: set changes registers and arguments on arrival, set_on_return changes what the call returns, and return_at_once returns from the function without running it; a hook logs and lets the process run on unless log is false. Setting one where there already is one replaces it and starts its count again. Each arrival that is looked at halts every thread for a moment, a millisecond or two in an app with a hundred threads and twice that with returns, so a condition or a log on code that runs thousands of times a second slows the app down a great deal: prefer a place that is reached less often, or end it with limit.",
        params: &[
            PID,
            ("address", "string", ADDRESS, true),
            ("condition", "string", CONDITION, false),
            ("log", "boolean", "Note each arrival that counts and let the process run on, instead of stopping it", false),
            ("capture", "string", "What to note of each arrival that counts: up to 16 expressions as in condition, separated by commas, for example \"arg0, str(arg1), u32[arg2+8], caller\". Shown by breakpoint_log, and with the stop when the breakpoint stops", false),
            ("returns", "boolean", "With log, on the first instruction of a function: also note what each noted call returns, as the function returned it, before a hook changes it", false),
            ("set", "string", "Hook: registers to change on each arrival that counts, separated by commas, each written register = value with the value as in condition, for example \"arg1 = 0, x2 = arg0 + 16\". All values are worked out from the registers as they came, so \"arg0 = arg1, arg1 = arg0\" swaps the two", false),
            ("set_on_return", "string", "Hook, on the first instruction of a function: registers to change where each call that counts returns, as in set, for example \"ret = 1\"; there, ret is what the function returned", false),
            ("return_at_once", "boolean", "Hook, on the first instruction of a function: return to the caller at once without running the function; give what it returns with set_on_return, as in \"ret = 0\", or ret is left as it was. Not for 32-bit programs", false),
            ("skip", "integer", "Let this many arrivals that count go by before the first one that stops or is noted", false),
            ("limit", "integer", "Remove the breakpoint by itself once it has stopped or noted this many times", false),
        ],
    },
    Tool {
        name: "remove_breakpoint",
        about: "Remove a breakpoint.",
        params: &[PID, ("address", "string", ADDRESS, true)],
    },
    Tool {
        name: "breakpoint_log",
        about: "Show what breakpoints set with log or capture have noted since the last look, oldest first: the thread, the breakpoint, which arrival it was, the captured values, and, where returns was asked for, a second line with what the call returned.",
        params: &[
            PID,
            ("wait_ms", "integer", "Collect for this long before answering, default 300", false),
            ("max", "integer", "Most lines to show, default 100; the newest are kept", false),
            ("filter", "string", "Only lines that contain this, such as a thread id, a function name or part of a captured text", false),
        ],
    },
    Tool {
        name: "signals",
        about: "Show or choose the signals an attached process is stopped for, before the program gets them. Any other signal goes straight to the program. From the start these are SIGILL, SIGABRT, SIGBUS and SIGFPE. SIGSEGV is left out because an Android app's runtime raises and handles it itself all the time; add it to catch a crash in native code where it happens, and resume from the stops that are not the crash. A stop for a signal says what the signal was over: the address a fault was at, or the process that sent it.",
        params: &[
            PID,
            ("stop", "string", "The signals to stop for, by name or number, separated by commas: \"SIGSEGV, SIGABRT\". With + or - before each, they are added to or taken from those chosen now: \"+SIGSEGV\". \"none\" for none, \"default\" for the first choice. Left out, the choice is only shown", false),
        ],
    },
    Tool {
        name: "drop_signal",
        about: "After a stop for a signal: forget that signal, so that the program never gets it and goes on, when resumed or stepped, as if it had not been raised. Without this, resume hands the signal to the program, which a crash then ends. A fault that is dropped happens again at once unless what caused it was put right first, for instance by moving pc past the instruction.",
        params: &[PID],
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
    Tool {
        name: "strings",
        about: "List the text found in memory: UTF-8 and UTF-16 strings. Give module to search a loaded file, or address and length for a range. Use query to keep only strings containing some text. Needs no attach.",
        params: &[
            PID,
            ("module", "string", "Search the regions whose path contains this, for example \"libgame.so\" or \"[heap]\"", false),
            ("address", "string", "Start of the range to search, instead of module", false),
            ("length", "integer", "Bytes to search from address, default 65536", false),
            ("query", "string", "Only strings containing this, ignoring case", false),
            ("min_length", "integer", "Shortest string to report, default 5", false),
            ("max", "integer", "Most strings to return, default 100", false),
        ],
    },
    Tool {
        name: "find_references",
        about: "Find what refers to an address: code that calls it, jumps to it or takes its address, and memory that holds it as a pointer. Use it on a function to find its callers, or on a string's address to find the code that uses the string. Needs no attach.",
        params: &[PID, ("address", "string", ADDRESS, true), ("max", "integer", "Most references to return, default 100", false)],
    },
    Tool {
        name: "decompile",
        about: "Read a function back as C: the whole function the address lies in, with the functions it calls named and the texts it uses shown. Far quicker to understand than disassemble; use that when the exact instructions or their addresses matter. The C is worked out from the machine code, so variable names and types are guesses, and where no symbol marks the function's start the address is taken for its first instruction. Needs no attach.",
        params: &[
            PID,
            ("address", "string", ADDRESS, true),
            ("mode", "string", "Only for a 32-bit ARM process, and only where the C comes out as nonsense: arm or thumb, the encoding the function is in. Left out, the function's symbol says, then an odd address, which means thumb, then the look of its first bytes", false),
        ],
    },
    Tool {
        name: "diagnostics",
        about: "What the debugger can tell about its own workings, for reporting a fault in the debugger itself rather than studying a program: when each session began and ended and why (kept across a restart of the debugger on the device, so it can be asked after a connection was lost), what passed between it and Android about apps that do not respond (whether Android asked, and what it was answered), and, with pid, the instructions the latest step out of that process went through.",
        params: &[("pid", "integer", "An attached process whose latest step out to show", false)],
    },
    Tool {
        name: "patches",
        about: "List the memory changes made with write_memory that are still in place, with the original bytes and the bytes there now.",
        params: &[PID],
    },
    Tool {
        name: "revert_patch",
        about: "Undo a write_memory: put the original bytes back. Without an address, undoes all of them.",
        params: &[PID, ("address", "string", "Any address inside the patch", false)],
    },
    Tool {
        name: "value_search",
        about: "Start a search for a number in writable memory, such as a score or a health value, and remember every place it was found. Follow with value_refine after the value has changed in the program to narrow the places down to the right one. Needs no attach.",
        params: &[
            PID,
            ("value", "string", "The number to look for", true),
            ("type", "string", "i8, i16, i32 (default), i64, f32 or f64", false),
            ("max", "integer", "Most places to list, default 20", false),
        ],
    },
    Tool {
        name: "value_refine",
        about: "Narrow down the search value_search started: keep only the places whose value now passes the filter. Repeat until few are left.",
        params: &[
            PID,
            ("filter", "string", "equal (to value), changed, unchanged, increased or decreased, compared with the previous look; any only shows the current values", true),
            ("value", "string", "The number to compare with, for equal", false),
            ("max", "integer", "Most places to list, default 20", false),
        ],
    },
    Tool {
        name: "trace_syscalls",
        about: "Turn the system call log of an attached process on or off. While it is on every system call the process makes is recorded with its arguments, result and the file path it names; read the record with syscall_log. The process runs slower while logged.",
        params: &[
            PID,
            ("enabled", "boolean", "true to start logging, false to stop", true),
            ("only", "string", "Record only these calls, separated by commas, for example \"openat,connect,read\"", false),
        ],
    },
    Tool {
        name: "syscall_log",
        about: "Show the system calls recorded since the last look, oldest first, as name(arguments) = result. Trailing zero arguments are left out; a negative result is an error. Requires trace_syscalls.",
        params: &[
            PID,
            ("wait_ms", "integer", "Collect for this long before answering, default 300", false),
            ("max", "integer", "Most calls to show, default 100; the newest are kept", false),
            ("filter", "string", "Only calls whose line contains this, such as a name or part of a path", false),
        ],
    },
];

/// The tool list in the shape `tools/list` returns, without the tools
/// `guard` rules out.
pub fn definitions(guard: &Guard) -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .filter(|tool| guard.write || !WRITE_TOOLS.contains(&tool.name))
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

fn plural(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

/// An amount of bytes the way a person reads it: 512 B, 12.5 K, 3.0 M.
fn size_text(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=0xf_ffff => format!("{:.1} K", bytes as f64 / 1024.0),
        _ => format!("{:.1} M", bytes as f64 / (1024.0 * 1024.0)),
    }
}

/// The Java method a function named after it is for, as Java writes it:
/// `Java_com_example_Foo_bar_1baz` is `com.example.Foo.bar_baz`. What
/// follows a double underscore, the signature of an overloaded method,
/// is left out.
fn java_name(function: &str) -> String {
    let mangled = function.strip_prefix("Java_").unwrap_or(function);
    let mut out = String::new();
    let mut chars = mangled.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '_' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('1') => {
                chars.next();
                out.push('_');
            }
            Some('2') => {
                chars.next();
                out.push(';');
            }
            Some('3') => {
                chars.next();
                out.push('[');
            }
            Some('0') => {
                chars.next();
                let code: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&code, 16).ok().and_then(char::from_u32) {
                    Some(decoded) => out.push(decoded),
                    None => out.push('?'),
                }
            }
            Some('_') => break,
            _ => out.push('.'),
        }
    }
    out
}

/// Why an import slot of the file `own` leads somewhere other than the
/// name it was looked up by; `None` where it leads where it should.
fn import_verdict(import: &ImportSlot, own: &str) -> Option<String> {
    // Empty, a weak name nothing defined; or still in its own file, where
    // a call is first sent through the loader to be bound.
    // The file it leads into defines the name: where the loader put it,
    // as the variant it chose or by another name for the same function.
    // The kernel's own code answers for some, such as gettimeofday.
    if import.value == 0
        || import.target_path == own
        || import.defined_there
        || matches!(import.target_path.as_str(), "[vdso]" | "[vsyscall]")
    {
        return None;
    }
    // One function goes by several names: `malloc` and `__libc_malloc`,
    // or `strlen` and the `__strlen_avx2` the loader chose for it.
    let core = |name: &str| {
        name.split('@')
            .next()
            .unwrap_or(name)
            .trim_start_matches('_')
            .to_lowercase()
    };
    let asked = core(&import.name);
    if let Some(target) = &import.target {
        let got = core(&target.name);
        // A variable may lie in the room after its file, which is no file,
        // and still be the file's: the symbol says so.
        if asked.is_empty() || got.contains(&asked) || asked.contains(&got) {
            return None;
        }
    }
    let path = &import.target_path;
    if !path.starts_with('/') || path.starts_with("/memfd:") {
        return Some("leads into memory that is no file".into());
    }
    match &import.target {
        Some(_) => Some(format!("not {}", import.name)),
        None => Some("leads to no named function".into()),
    }
}

/// Whether `path` is one of the system's own files rather than the app's.
fn system_path(path: &str) -> bool {
    const SYSTEM: &[&str] = &[
        "/system/",
        "/system_ext/",
        "/apex/",
        "/product/",
        "/vendor/",
        "/odm/",
    ];
    SYSTEM.iter().any(|dir| path.starts_with(dir))
        || path.contains("@system@")
        || path.contains("@apex@")
        || path.contains("/boot")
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

/// Which of 32-bit ARM's two encodings the assistant asked code be read as.
fn code_mode(args: &Value) -> Result<Option<CodeMode>, String> {
    match text(args, "mode") {
        None => Ok(None),
        Some("arm") => Ok(Some(CodeMode::Arm)),
        Some("thumb") => Ok(Some(CodeMode::Thumb)),
        Some(other) => Err(format!("mode must be arm or thumb, not {other}")),
    }
}

fn symbol_label(symbol: &SymbolRef) -> String {
    match symbol.offset {
        0 => format!("{}!{}", symbol.module, symbol.name),
        offset => format!("{}!{}+{offset:#x}", symbol.module, symbol.name),
    }
}

/// How far `addr` is into what `region` maps. For a file that is counted
/// from where its beginning is mapped, so that every part of a library is
/// measured from the one base, as the library's own addresses are; a
/// part's offset in the file differs from that by a page or more. Where
/// the beginning is not mapped, the offset in the file is all there is.
fn distance(regions: &[MapRegion], region: &MapRegion, addr: u64) -> u64 {
    let in_file = addr - region.start + region.offset;
    if !region.path.starts_with('/') || region.offset == 0 {
        return in_file;
    }
    regions
        .iter()
        .filter(|r| r.path == region.path && r.offset == 0 && r.start < region.start)
        .map(|r| addr - r.start)
        .min()
        .filter(|&from_base| from_base >= in_file)
        .unwrap_or(in_file)
}

fn region_label(regions: &[MapRegion], region: &MapRegion, addr: u64) -> String {
    // A file goes by its name alone. What is no file keeps its whole name,
    // which may have a path in it: `[anon:dalvik-/system/framework/boot.art]`.
    let name = match region.path.as_str() {
        "" => "anonymous memory",
        path if path.starts_with('/') => path.rsplit('/').next().unwrap_or(path),
        path => path,
    };
    format!("{name}+{:#x}", distance(regions, region, addr))
}

/// An address without the tag Android's allocator puts in the top byte of
/// the pointers it hands out. The processor ignores that byte; the list of
/// mappings does not have it.
fn untagged(addr: u64) -> u64 {
    match addr >> 56 {
        0 | 0xff => addr,
        _ => addr & 0x00ff_ffff_ffff_ffff,
    }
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
        StopReason::Signal => match stop.addr {
            Some(addr) => format!("{} over address {}", signal::label(stop.signal), hex(addr)),
            None => signal::label(stop.signal),
        },
    }
}

/// A number a breakpoint noted, the way it is most likely meant: small
/// ones in decimal, also below zero, and the rest, addresses mostly, in
/// hexadecimal.
fn noted_number(value: u64) -> String {
    match value as i64 {
        below @ -0xffff..=-1 => below.to_string(),
        _ if value > 0xffff => hex(value),
        _ => value.to_string(),
    }
}

/// The expressions in a list the assistant gave: commas and semicolons
/// part them wherever they are not inside a text or brackets.
fn expressions(list: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let (mut depth, mut quoted, mut escaped) = (0u32, false, false);
    for c in list.chars() {
        let part = parts.last_mut().expect("never empty");
        if quoted {
            part.push(c);
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            ',' | ';' if depth == 0 => {
                parts.push(String::new());
                continue;
            }
            '"' => quoted = true,
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        part.push(c);
    }
    parts
        .iter()
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

/// What a breakpoint does when it is reached, and how often it has been.
fn rule_text(info: &BreakpointInfo) -> String {
    let rule = &info.rule;
    let times = |n: u64| format!("{n} time{}", if n == 1 { "" } else { "s" });
    let mut parts = vec![if rule.log {
        "notes arrivals and lets the process run on".to_string()
    } else {
        "stops the process".to_string()
    }];
    if !rule.condition.is_empty() {
        parts.push(format!("only when {}", rule.condition));
    }
    if rule.skip > 0 {
        parts.push(format!("not the first {}", times(rule.skip as u64)));
    }
    if rule.limit > 0 {
        parts.push(format!("removes itself after {}", times(rule.limit as u64)));
    }
    if !rule.capture.is_empty() {
        parts.push(format!("notes {}", rule.capture.join(", ")));
    }
    if rule.returns {
        parts.push("notes what the call returns".to_string());
    }
    if !rule.set.is_empty() {
        parts.push(format!("sets {}", rule.set.join(", ")));
    }
    if rule.return_at_once {
        parts.push("returns at once without running the function".to_string());
    }
    if !rule.on_return.is_empty() {
        parts.push(format!(
            "{} {}",
            if rule.return_at_once {
                "returning"
            } else {
                "where the call returns, sets"
            },
            rule.on_return.join(", ")
        ));
    }
    parts.push(if rule.condition.is_empty() {
        format!("reached {}", times(info.hits))
    } else {
        format!("its condition held {}", times(info.hits))
    });
    if info.failed > 0 {
        parts.push(format!(
            "it could not be worked out {}, those arrivals were let by unchanged; the last \
             time because: {}",
            times(info.failed),
            info.failure.as_deref().unwrap_or("unknown")
        ));
    }
    parts.join("; ")
}

/// The rule the assistant gave a breakpoint: none, for one that stops
/// every time it is reached.
fn rule(args: &Value) -> Result<BreakRule, String> {
    let flag = |key: &str| match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(set)) => Ok(*set),
        Some(Value::String(set)) if set == "true" || set == "false" => Ok(set == "true"),
        Some(_) => Err(format!("{key} must be true or false")),
    };
    let count = |key: &str| {
        let given = number(args, key)?.unwrap_or(0);
        u32::try_from(given).map_err(|_| format!("{key} is too large"))
    };
    let list = |key: &str, what: &str| {
        let wrong = || format!("{key} must be a text: {what} separated by commas");
        let given = match args.get(key) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(list)) => expressions(list),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(|one| one.trim().to_string()))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(wrong)?,
            Some(_) => return Err(wrong()),
        };
        if given.len() > MAX_CAPTURES {
            return Err(format!(
                "{key} takes at most {MAX_CAPTURES} {what}, and this is {}",
                given.len()
            ));
        }
        Ok(given)
    };
    let capture = list("capture", "expressions")?;
    let set = list("set", "changes such as arg1 = 0")?;
    let on_return = list("set_on_return", "changes such as ret = 0")?;
    let return_at_once = flag("return_at_once")?;
    let changes = !set.is_empty() || !on_return.is_empty() || return_at_once;
    // A hook is there to change the call and let the program run on.
    let log = match args.get("log") {
        None | Some(Value::Null) if changes => true,
        _ => flag("log")?,
    };
    Ok(BreakRule {
        condition: text(args, "condition").unwrap_or("").trim().to_string(),
        skip: count("skip")?,
        limit: count("limit")?,
        log,
        capture,
        returns: flag("returns")?,
        set,
        on_return,
        return_at_once,
    })
}

/// Which signals a process is stopped for, said in full.
fn stops_for(signals: &[i32]) -> String {
    if signals.is_empty() {
        return "No signal stops the process: each goes straight to the program.".to_string();
    }
    let names: Vec<String> = signals.iter().map(|&s| signal::label(s)).collect();
    format!(
        "Signals that stop the process before the program gets them: {}. Any other goes \
         straight to the program.",
        names.join(", ")
    )
}

/// The values a breakpoint noted, each after the expression it is the
/// value of where those are known, and with what it points at in `places`.
fn values_text(values: &[Captured], names: &[String], places: &HashMap<u64, String>) -> String {
    let named = names.len() == values.len();
    let shown = values.iter().enumerate().map(|(nth, value)| {
        let shown = match (&value.error, &value.text) {
            (Some(error), _) => format!("<{error}>"),
            (None, Some(text)) => format!("{text:?}"),
            (None, None) => match places.get(&untagged(value.value)) {
                Some(place) => format!("{} ({place})", noted_number(value.value)),
                None => noted_number(value.value),
            },
        };
        if named {
            format!("{} = {shown}", names[nth])
        } else {
            shown
        }
    });
    shown.collect::<Vec<_>>().join(", ")
}

/// A message from a daemon that does not know a command, put so that
/// the assistant can tell the person what to do about it.
fn outdated(error: String) -> String {
    if error.contains("unknown variant") {
        return "The debugger on the device is older than this server and does not know this \
                yet. Ask the person to update DroidDbg on the device to the version of this \
                server."
            .to_string();
    }
    error
}

/// The width and kind of a value type such as `i32`.
fn value_type(name: &str) -> Result<(usize, ValueKind), String> {
    Ok(match name {
        "i8" => (1, ValueKind::Int),
        "i16" => (2, ValueKind::Int),
        "i32" => (4, ValueKind::Int),
        "i64" => (8, ValueKind::Int),
        "f32" => (4, ValueKind::Float),
        "f64" => (8, ValueKind::Float),
        other => {
            return Err(format!(
                "type must be i8, i16, i32, i64, f32 or f64, not {other}"
            ))
        }
    })
}

/// A number the assistant gave, as the bytes memory holds it in.
fn value_bytes(args: &Value, width: usize, kind: ValueKind) -> Result<Vec<u8>, String> {
    let given = match args.get("value") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => return Err("value is required".into()),
    };
    let bad = || format!("value is not a number: {given}");
    if kind == ValueKind::Float {
        let number: f64 = given.parse().map_err(|_| bad())?;
        return Ok(match width {
            4 => (number as f32).to_le_bytes().to_vec(),
            _ => number.to_le_bytes().to_vec(),
        });
    }
    let number: i128 = match given.strip_prefix('-') {
        Some(rest) => -(parse_number(rest).ok_or_else(bad)? as i128),
        None => parse_number(&given).ok_or_else(bad)? as i128,
    };
    let bits = 8 * width as u32;
    if number < -(1i128 << (bits - 1)) || number >= (1i128 << bits) {
        return Err(format!("{given} does not fit in {width} bytes"));
    }
    Ok((number as i64).to_le_bytes()[..width].to_vec())
}

fn value_text(bytes: &[u8], float: bool) -> String {
    match (float, bytes.len()) {
        (true, 4) => f32::from_le_bytes(bytes.try_into().expect("4 bytes")).to_string(),
        (true, 8) => f64::from_le_bytes(bytes.try_into().expect("8 bytes")).to_string(),
        _ => {
            let mut wide = [0u8; 8];
            wide[..bytes.len()].copy_from_slice(bytes);
            let shift = 64 - 8 * bytes.len() as u32;
            ((i64::from_le_bytes(wide) << shift) >> shift).to_string()
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A system call's result the way strace prints it.
fn result_text(ret: i64) -> String {
    let name = match -ret {
        1 => "EPERM",
        2 => "ENOENT",
        3 => "ESRCH",
        4 => "EINTR",
        5 => "EIO",
        9 => "EBADF",
        10 => "ECHILD",
        11 => "EAGAIN",
        12 => "ENOMEM",
        13 => "EACCES",
        14 => "EFAULT",
        16 => "EBUSY",
        17 => "EEXIST",
        19 => "ENODEV",
        20 => "ENOTDIR",
        21 => "EISDIR",
        22 => "EINVAL",
        24 => "EMFILE",
        25 => "ENOTTY",
        28 => "ENOSPC",
        32 => "EPIPE",
        38 => "ENOSYS",
        95 => "EOPNOTSUPP",
        110 => "ETIMEDOUT",
        111 => "ECONNREFUSED",
        115 => "EINPROGRESS",
        // The kernel's own codes for a call that a signal cut short and
        // that starts again by itself.
        512..=516 => "interrupted, restarts",
        _ => "",
    };
    match ret {
        -4095..=-1 if !name.is_empty() => format!("-1 {name}"),
        -4095..=-1 => format!("-1 errno {}", -ret),
        0..=0xffff => ret.to_string(),
        _ => format!("{ret:#x}"),
    }
}

fn call_text(call: &SyscallRecord) -> String {
    // The daemon sends as many arguments as the call takes.
    let args: Vec<String> = call
        .args
        .iter()
        .map(|&a| if a > 0xffff { hex(a) } else { a.to_string() })
        .collect();
    let mut out = format!("[{}] {}({})", call.tid, call.name, args.join(", "));
    if let Some(ret) = call.ret {
        let _ = write!(out, " = {}", result_text(ret));
    }
    if let Some(path) = &call.path {
        let _ = write!(out, "  \"{path}\"");
    }
    out
}

fn exit_text(status: ExitStatus) -> String {
    match status {
        ExitStatus::Code(code) => format!("exited with code {code}"),
        ExitStatus::Signal(signal) => format!("was killed by {}", signal::label(signal)),
        ExitStatus::Unknown => "exited".into(),
    }
}

impl Server {
    pub fn new(transport: Transport, guard: Guard, dumps: PathBuf) -> Self {
        Server {
            transport,
            link: None,
            guard,
            held: HashMap::new(),
            notices: Vec::new(),
            dumps,
        }
    }

    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// Called now and then while no tool is running: lets go of every
    /// process that has been stopped for too long with nothing asked of it,
    /// so that a forgotten session does not leave an app frozen.
    pub fn idle(&mut self) {
        let Some(link) = self.link.as_mut() else {
            return;
        };
        // Whatever the hold, what the daemon sent is taken in: a log that
        // nobody reads is kept to its newest part, not without end.
        link.listen(Duration::ZERO);
        let Some(hold) = self.guard.hold else { return };
        let stopped: Vec<i32> = link
            .targets
            .iter()
            .filter(|(_, target)| target.stop.is_some() && target.exited.is_none())
            .map(|(pid, _)| *pid)
            .collect();
        self.held.retain(|pid, _| stopped.contains(pid));
        let now = Instant::now();
        for pid in stopped {
            let since = *self.held.entry(pid).or_insert(now);
            if now.duration_since(since) < hold {
                continue;
            }
            self.held.remove(&pid);
            let _ = link.call(Command::Detach { pid }, &[]);
            link.targets.remove(&pid);
            self.notices.push(format!(
                "Note: process {pid} was left stopped for {} seconds with no tool called, so it \
                 was detached and is running again. Its breakpoints and watchpoints are gone. \
                 Attach again to go on.",
                hold.as_secs()
            ));
        }
    }

    /// Why `pid` may not be stopped or changed, as an error for the
    /// assistant, if the guard says so.
    fn check_process(&mut self, pid: i32, what: &str) -> Result<(), String> {
        if self.guard.system {
            return Ok(());
        }
        let Reply::Processes { processes } = self.ask(Command::ListProcesses {})? else {
            return Err("unexpected reply".into());
        };
        match kept(&processes, pid) {
            Some(why) => Err(format!(
                "Refused to {what} process {pid}: {why}. Stopping or changing it can freeze or \
                 restart the whole device. Reading it is still possible. Only the person who \
                 started this server can allow more, with --allow-system."
            )),
            None => Ok(()),
        }
    }

    /// A warning when the system has frozen `pid`, empty when it has not:
    /// waiting on a frozen process is waiting for nothing.
    fn frozen_note(&mut self, pid: i32) -> &'static str {
        let frozen = match self.ask(Command::ListProcesses {}) {
            Ok(Reply::Processes { processes }) => {
                processes.iter().any(|p| p.pid == pid && p.frozen)
            }
            _ => false,
        };
        if frozen {
            "Frozen by Android: the app is in the background and runs no code at all, so no \
             breakpoint is reached and no system call is made. Ask the person to open the app \
             and keep it on screen. Reading its memory works as it is."
        } else {
            ""
        }
    }

    /// Runs one tool. `Err` is a message for the assistant, not a crash.
    pub fn call(&mut self, name: &str, args: &Value) -> Outcome {
        let outcome = self.run(name, args);
        // Whatever was stopped has just been attended to.
        self.held.clear();
        if self.notices.is_empty() {
            return outcome;
        }
        let notes = std::mem::take(&mut self.notices).join("\n");
        match outcome {
            Ok(text) => Ok(format!("{notes}\n\n{text}")),
            Err(text) => Err(format!("{notes}\n\n{text}")),
        }
    }

    fn link(&mut self) -> Result<&mut Link, String> {
        if self.link.as_ref().is_some_and(|link| link.dead) {
            self.link = None;
        }
        if let Some(newer) = Link::newer(&self.transport) {
            self.link = Some(newer);
        }
        if self.link.is_none() {
            self.link = Some(Link::open(&self.transport)?);
        }
        Ok(self.link.as_mut().expect("just opened"))
    }

    fn run(&mut self, name: &str, args: &Value) -> Outcome {
        if WRITE_TOOLS.contains(&name) && !self.guard.write {
            return Err(format!(
                "{name} is switched off: this server was started without permission to change \
                 the programs it looks at. Only the person who started it can allow that, with \
                 --allow-write."
            ));
        }
        if name == "set_breakpoint" && !self.guard.write && rule(args).is_ok_and(|r| r.changes()) {
            return Err(
                "set, set_on_return and return_at_once are switched off: a breakpoint that \
                 changes the call is a hook, and this server was started without permission to \
                 change the programs it looks at. Only the person who started it can allow \
                 that, with --allow-write."
                    .into(),
            );
        }
        match name {
            "list_processes" => self.list_processes(args),
            "memory_map" => self.memory_map(args),
            "read_memory" => self.read_memory(args),
            "write_memory" => self.write_memory(args),
            "search_memory" => self.search_memory(args),
            "dump_memory" => self.dump_memory(args),
            "dump_module" => self.dump_module(args),
            "find_dex" => self.find_dex(args),
            "changed_code" => self.changed_code(args),
            "imports" => self.imports(args),
            "functions" => self.functions(args),
            "calls" => self.calls(args),
            "jni_methods" => self.jni_methods(args),
            "disassemble" => self.disassemble(args),
            "find_symbols" => self.find_symbols(args),
            "attach" => self.attach(args),
            "launch" => self.launch(args),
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
            "breakpoint_log" => self.breakpoint_log(args),
            "signals" => self.signals(args),
            "drop_signal" => self.drop_signal(args),
            "set_watchpoint" | "remove_watchpoint" => self.watchpoint(name, args),
            "strings" => self.strings(args),
            "find_references" => self.find_references(args),
            "decompile" => self.decompile(args),
            "diagnostics" => self.diagnostics(args),
            "patches" => self.patches(args),
            "revert_patch" => self.revert_patch(args),
            "value_search" => self.value_search(args),
            "value_refine" => self.value_refine(args),
            "trace_syscalls" => self.trace_syscalls(args),
            "syscall_log" => self.syscall_log(args),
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
        if let Some(addr) = self.in_file(pid, name, offset)? {
            return Ok(addr);
        }
        let name = name.rsplit('!').next().unwrap_or(name);
        let Reply::Symbols { symbols, .. } = self.ask(Command::FindSymbols {
            pid,
            query: name.to_string(),
            max: 200,
            only: None,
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

    /// Where in memory the place a label such as `libgame.so+0x2010` names
    /// is now: the way back from what [`Tools::locate`] gives, which holds
    /// from one run of the program to the next. `None` when no file in
    /// memory goes by the name.
    fn in_file(&mut self, pid: i32, name: &str, offset: u64) -> Result<Option<u64>, String> {
        let Reply::Maps { regions } = self.ask(Command::Maps { pid })? else {
            return Err("unexpected reply".into());
        };
        let file = name.split('@').next().unwrap_or(name);
        // The file's own mappings, and memory right after one that is no
        // file: the room it leaves for variables that start out as nothing.
        let mut parts: Vec<&MapRegion> = Vec::new();
        for region in &regions {
            let own = region.path.starts_with('/') && region.path.rsplit('/').next() == Some(file);
            let follows = parts.last().is_some_and(|last| last.end == region.start);
            if own || (follows && !region.path.starts_with('/')) {
                parts.push(region);
            }
        }
        if parts.is_empty() {
            return Ok(None);
        }
        let Reply::Names { images, .. } = self.ask(Command::Symbolize {
            pid,
            addrs: parts.iter().map(|r| r.start).collect(),
        })?
        else {
            return Err("unexpected reply".into());
        };
        // A program may have the file in memory a second time just to read
        // it: the copy that is run is the one to take.
        let found = parts
            .iter()
            .zip(&images)
            .filter_map(|(part, image)| {
                let image = image.as_ref().filter(|image| image.module == name)?;
                let into = offset.checked_sub(image.addr)?;
                (into < part.end - part.start).then(|| {
                    let rank = (!part.perms.contains('x'), !part.perms.contains('w'));
                    (rank, part.start + into)
                })
            })
            .min()
            .map(|(_, addr)| addr);
        // A daemon from before it told of files, or a file that is no
        // library: count as the label was counted.
        let known = images.iter().any(Option::is_some);
        let found = found.or_else(|| {
            parts.iter().filter(|_| !known).find_map(|part| {
                let into = offset.checked_sub(distance(&regions, part, part.start))?;
                (into < part.end - part.start).then(|| part.start + into)
            })
        });
        found
            .map(Some)
            .ok_or_else(|| format!("{name} has nothing in memory at {offset:#x}"))
    }

    /// Names addresses: the function when a symbol covers it, otherwise
    /// the file and the address the file gives the place, or nothing for
    /// what is not mapped.
    fn locate(&mut self, pid: i32, addrs: &[u64]) -> Result<Vec<Option<String>>, String> {
        let addrs: Vec<u64> = addrs.iter().map(|&addr| untagged(addr)).collect();
        let Reply::Names { names, images } = self.ask(Command::Symbolize {
            pid,
            addrs: addrs.clone(),
        })?
        else {
            return Err("unexpected reply".into());
        };
        let Reply::Maps { regions } = self.ask(Command::Maps { pid })? else {
            return Err("unexpected reply".into());
        };
        let mut images = images.into_iter();
        Ok(addrs
            .iter()
            .zip(names)
            .map(|(&addr, symbol)| match (symbol, images.next().flatten()) {
                (Some(symbol), _) => Some(symbol_label(&symbol)),
                (None, Some(image)) => Some(format!("{}+{:#x}", image.module, image.addr)),
                (None, None) => regions
                    .iter()
                    .find(|r| (r.start..r.end).contains(&addr))
                    .map(|r| region_label(&regions, r, addr)),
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
        if let Ok(Reply::Instructions { instructions, .. }) = self.ask(Command::Disasm {
            pid,
            addr: stop.pc,
            before: 0,
            count: 1,
            mode: None,
        }) {
            if let Some(insn) = instructions.first() {
                let _ = write!(out, "\nnext instruction: {}", insn.text);
            }
        }
        if stop.reason == StopReason::Breakpoint {
            if let Some(noted) = self.noted_with(pid, stop)? {
                let _ = write!(out, "\n{noted}");
            }
        }
        if stop.reason == StopReason::Signal {
            if let Some(sender) = stop.sender {
                let from = self.sender_text(pid, sender);
                let _ = write!(out, "\nThe signal was{from}.");
            }
            out.push_str(
                "\nThe program has not been given the signal yet: resume or step hands it over, \
                 and what the program does with it then takes its course.",
            );
            if self.guard.write {
                out.push_str(" drop_signal forgets it instead.");
            }
        }
        if !stop.delivered.is_empty() {
            let signals: Vec<String> = stop
                .delivered
                .iter()
                .map(|s| {
                    let from = self.sender_text(pid, s.sender);
                    format!("{}{from}", signal::label(s.signal))
                })
                .collect();
            let _ = write!(
                out,
                "\nWhile thread {} was stepping it was given {}. A signal the program handles \
                 takes the thread into its handler, so this stop may be inside that handler \
                 and not where the step was heading; the backtrace shows which.",
                stop.tid,
                signals.join(", ")
            );
        }
        if stop.reason == StopReason::Watchpoint {
            out.push_str(
                "\nThe access has already happened. The instruction that made it is the one before pc, \
                 or the one at pc if that is a repeated string instruction still under way.",
            );
        }
        Ok(out)
    }

    /// Who sent a signal to `pid`, as the end of a sentence about it.
    fn sender_text(&mut self, pid: i32, sender: i32) -> String {
        if sender == 0 {
            return " raised by the kernel".to_string();
        }
        if sender == pid {
            return " sent by the process itself".to_string();
        }
        let name = match self.ask(Command::ListProcesses {}) {
            Ok(Reply::Processes { processes }) => processes
                .into_iter()
                .find(|p| p.pid == sender)
                .map(|p| p.name),
            _ => None,
        };
        match name {
            Some(name) => format!(" sent by process {sender} ({name})"),
            None => format!(" sent by process {sender}"),
        }
    }

    /// What the breakpoint a thread has stopped at noted of this arrival,
    /// if it is one that counts its arrivals or notes values.
    fn noted_with(&mut self, pid: i32, stop: &StopInfo) -> Result<Option<String>, String> {
        let Some(target) = self.link()?.targets.get(&pid) else {
            return Ok(None);
        };
        let Some(rule) = target.rules.get(&stop.pc).cloned() else {
            return Ok(None);
        };
        let arrival = target
            .hits
            .iter()
            .rev()
            .find(|hit| hit.tid == stop.tid && hit.addr == stop.pc && hit.ret.is_none())
            .cloned();
        let Some(hit) = arrival else {
            return Ok(None);
        };
        let places = self.code_places(pid, &hit.values)?;
        let mut out = format!(
            "This is arrival {} of those this breakpoint counts.",
            hit.count
        );
        let values = values_text(&hit.values, &rule.capture, &places);
        if !values.is_empty() {
            let _ = write!(out, " Noted: {values}");
        }
        if hit.last {
            out.push_str("\nThat was its last: the breakpoint has removed itself.");
        }
        Ok(Some(out))
    }

    /// What the numbers among noted values point at, where that is code
    /// or data of a file: a caller, a function handed over. What points
    /// into memory nobody named is left without a name.
    fn code_places(
        &mut self,
        pid: i32,
        values: &[Captured],
    ) -> Result<HashMap<u64, String>, String> {
        let mut addrs: Vec<u64> = values
            .iter()
            .filter(|v| v.text.is_none() && v.error.is_none() && v.value > 0xffff)
            .map(|v| untagged(v.value))
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(4096);
        if addrs.is_empty() {
            return Ok(HashMap::new());
        }
        let Reply::Names { names, images } = self.ask(Command::Symbolize {
            pid,
            addrs: addrs.clone(),
        })?
        else {
            return Err("unexpected reply".into());
        };
        let mut images = images.into_iter();
        Ok(addrs
            .into_iter()
            .zip(names)
            .filter_map(|(addr, symbol)| {
                let place = match (symbol, images.next().flatten()) {
                    (Some(symbol), _) => symbol_label(&symbol),
                    (None, Some(image)) => format!("{}+{:#x}", image.module, image.addr),
                    (None, None) => return None,
                };
                Some((addr, place))
            })
            .collect())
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
                "{:6} {:6} {:9.1}  {name}{}",
                p.pid,
                p.uid,
                p.rss_kb as f64 / 1024.0,
                if p.frozen { "  (frozen)" } else { "" }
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
        self.check_process(pid, "write to")?;
        let addr = self.address(pid, args.get("address"))?;
        let bytes = parse_hex_bytes(text(args, "hex").ok_or("hex is required")?)?;
        let read = Command::ReadMem {
            pid,
            addr,
            len: bytes.len() as u32,
        };
        let same = self
            .link()?
            .call(read, &[])
            .is_ok_and(|(_, before)| before == bytes);
        match self
            .link()?
            .call(Command::WriteMem { pid, addr }, &bytes)?
            .0
        {
            Reply::Written { len } if same => Ok(format!(
                "Wrote {len} bytes at {}, the same bytes that were there: nothing changed, \
                 so no patch is listed and there is nothing to revert.",
                hex(addr)
            )),
            Reply::Written { len } => Ok(format!("Wrote {len} bytes at {}.", hex(addr))),
            _ => Err("unexpected reply".into()),
        }
    }

    /// The stretches of memory the file `module` names is mapped at, each
    /// run of regions that follow one another as one stretch.
    fn module_ranges(&mut self, pid: i32, module: &str) -> Result<Vec<(u64, u64)>, String> {
        let Reply::Maps { regions } = self.ask(Command::Maps { pid })? else {
            return Err("unexpected reply".into());
        };
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for region in regions
            .iter()
            .filter(|r| r.readable() && r.path.contains(module))
        {
            match ranges.last_mut() {
                Some(last) if last.1 == region.start => last.1 = region.end,
                _ => ranges.push((region.start, region.end)),
            }
        }
        if ranges.is_empty() {
            return Err(format!(
                "no readable region has {module} in its path; see memory_map"
            ));
        }
        Ok(ranges)
    }

    fn search_memory(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let signature = match (text(args, "hex"), text(args, "text")) {
            (Some(hex), None) => Signature::parse(hex)?,
            (None, Some(text)) => Signature::exact(text.as_bytes()),
            _ => return Err("give exactly one of hex and text".into()),
        };
        let max = number(args, "max")?.unwrap_or(50).clamp(1, 1000) as u32;
        let writable_only = args
            .get("writable_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // Where to look: everywhere, unless a file or a range was named.
        let ranges = match (text(args, "module"), args.get("address")) {
            (Some(module), _) => Some(self.module_ranges(pid, module)?),
            (None, Some(value)) if !value.is_null() => {
                let start = self.address(pid, Some(value))?;
                let len = number(args, "length")?
                    .filter(|&len| len > 0)
                    .ok_or("with address, length says how many bytes to search")?;
                Some(vec![(start, start.saturating_add(len))])
            }
            _ => None,
        };
        let mut addrs = Vec::new();
        let mut truncated = false;
        match ranges {
            // Plain bytes everywhere: asked the way a daemon of any age knows.
            None if signature.is_exact() => {
                let cmd = Command::Scan {
                    pid,
                    writable_only,
                    max_matches: max,
                };
                let Reply::Matches {
                    addrs: found,
                    truncated: more,
                } = self.link()?.call(cmd, &signature.pattern)?.0
                else {
                    return Err("unexpected reply".into());
                };
                (addrs, truncated) = (found, more);
            }
            ranges => {
                let payload = signature.payload();
                for range in ranges.map_or(vec![None], |list| list.into_iter().map(Some).collect())
                {
                    if addrs.len() >= max as usize {
                        truncated = true;
                        break;
                    }
                    let cmd = Command::FindSignature {
                        pid,
                        start: range.map(|(start, _)| start),
                        end: range.map(|(_, end)| end),
                        writable_only,
                        max_matches: max - addrs.len() as u32,
                    };
                    let reply = self.link()?.call(cmd, &payload).map_err(outdated)?.0;
                    let Reply::Matches {
                        addrs: found,
                        truncated: more,
                    } = reply
                    else {
                        return Err("unexpected reply".into());
                    };
                    addrs.extend(found);
                    truncated |= more;
                }
            }
        }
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
        if addrs.is_empty() && !signature.is_exact() {
            out.push_str(
                "(no code or data fits; a signature that is too exact misses other builds: \
                 leave open every byte that holds an address or an offset)\n",
            );
        }
        Ok(out)
    }

    fn regions(&mut self, pid: i32) -> Result<Vec<MapRegion>, String> {
        match self.ask(Command::Maps { pid })? {
            Reply::Maps { regions } => Ok(regions),
            _ => Err("unexpected reply".into()),
        }
    }

    /// Reads `len` bytes from `addr` in `pid` as a dump does: what cannot
    /// be read is left as zeros and counted.
    fn read_out(&mut self, pid: i32, addr: u64, len: u64) -> Result<dump::Bytes, String> {
        let link = self.link()?;
        let mut read = |addr: u64, len: usize| {
            let cmd = Command::ReadMem {
                pid,
                addr,
                len: len as u32,
            };
            link.call(cmd, &[])
                .map(|(_, data)| data)
                .unwrap_or_default()
        };
        let bytes = read_stretch(&mut read, addr, len);
        if link.dead {
            return Err("the daemon went away during the dump".into());
        }
        Ok(bytes)
    }

    /// Writes a dump into the dump directory under a name made safe.
    fn save(&self, name: &str, data: &[u8]) -> Result<String, String> {
        let shown = self.dumps.display();
        std::fs::create_dir_all(&self.dumps)
            .map_err(|e| format!("cannot make the dump directory {shown}: {e}"))?;
        let path = self.dumps.join(dump::file_name(name));
        std::fs::write(&path, data).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(path.display().to_string())
    }

    fn dump_memory(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let len = number(args, "length")?
            .filter(|&len| len > 0)
            .ok_or("length is required")?;
        if len > dump::MAX_FILE {
            return Err(format!(
                "at most {} bytes are dumped at once",
                dump::MAX_FILE
            ));
        }
        let end = addr.saturating_add(len);
        let regions = self.regions(pid)?;
        let mut data = vec![0u8; len as usize];
        let mut read = 0;
        // Only what is mapped readable is asked for: a gap costs nothing.
        for region in regions
            .iter()
            .filter(|r| r.readable() && r.end > addr && r.start < end)
        {
            let (from, to) = (region.start.max(addr), region.end.min(end));
            let bytes = self.read_out(pid, from, to - from)?;
            let at = (from - addr) as usize;
            data[at..at + bytes.data.len()].copy_from_slice(&bytes.data);
            read += (to - from) - bytes.missing;
        }
        if read == 0 {
            return Err(format!(
                "nothing from {} on can be read; see memory_map",
                hex(addr)
            ));
        }
        let path = self.save(&format!("{pid}-{addr:x}-{len:x}.bin"), &data)?;
        let mut out = format!("Saved {} from {} to {path}.", size_text(len), hex(addr));
        if read < len {
            let _ = write!(
                out,
                " {} of it could not be read and is zeros.",
                size_text(len - read)
            );
        }
        Ok(out)
    }

    /// Where the ELF header of the library `address` or `module` names is.
    fn image_start(&mut self, pid: i32, args: &Value) -> Result<(u64, String), String> {
        let regions = self.regions(pid)?;
        let starts_elf = |server: &mut Self, at: u64| {
            server
                .read_out(pid, at, 4)
                .is_ok_and(|bytes| bytes.data == b"\x7fELF")
        };
        if let Some(value) = args.get("address").filter(|v| !v.is_null()) {
            let addr = self.address(pid, Some(value))?;
            let region = regions
                .iter()
                .find(|r| r.start <= addr && addr < r.end)
                .ok_or_else(|| format!("nothing is mapped at {}", hex(addr)))?
                .clone();
            // The header is at the start of the image's first mapping, which
            // is this one or one of the same file before it.
            let mut before: Vec<&MapRegion> = regions
                .iter()
                .filter(|r| r.path == region.path && r.start <= region.start)
                .filter(|r| !region.path.is_empty() || r.start == region.start)
                .collect();
            before.sort_by_key(|r| std::cmp::Reverse(r.start));
            for candidate in before {
                if candidate.readable() && starts_elf(self, candidate.start) {
                    return Ok((candidate.start, region.path));
                }
            }
            return Err(format!(
                "no ELF header is mapped at or before {} in {}",
                hex(addr),
                if region.path.is_empty() {
                    "its memory"
                } else {
                    &region.path
                }
            ));
        }
        let module = text(args, "module").ok_or("give module or address")?;
        let mut paths: Vec<&str> = regions
            .iter()
            .filter(|r| r.path.contains(module))
            .map(|r| r.path.as_str())
            .collect();
        paths.dedup();
        paths.sort_unstable();
        paths.dedup();
        let path = match paths.as_slice() {
            [] => {
                return Err(format!(
                    "no mapped file has {module} in its path; see memory_map"
                ))
            }
            [one] => one.to_string(),
            many => {
                return Err(format!(
                    "{} files have {module} in their path; name one more exactly:\n{}",
                    many.len(),
                    many.join("\n")
                ))
            }
        };
        let mapped: Vec<MapRegion> = regions
            .iter()
            .filter(|r| r.path == path && r.readable())
            .cloned()
            .collect();
        let mut starts = Vec::new();
        for region in &mapped {
            if starts_elf(self, region.start) {
                starts.push(region.start);
            }
        }
        // A file may also be mapped whole just to be read; the copy that
        // runs is the one followed by code of the same file.
        let runs = |start: u64| {
            mapped
                .iter()
                .any(|r| r.start >= start && r.executable() && r.start - start < 1 << 32)
        };
        let running: Vec<u64> = starts.iter().copied().filter(|&s| runs(s)).collect();
        let starts = if running.is_empty() { starts } else { running };
        match starts.as_slice() {
            [] => Err(format!("{path} has no ELF header in memory")),
            [one] => Ok((*one, path)),
            many => Err(format!(
                "{path} holds {} libraries; give an address inside the one to save: {}",
                many.len(),
                many.iter().map(|&s| hex(s)).collect::<Vec<_>>().join(", ")
            )),
        }
    }

    fn dump_module(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let (base, path) = self.image_start(pid, args)?;
        let link = self.link()?;
        let mut read = |addr: u64, len: usize| {
            let cmd = Command::ReadMem {
                pid,
                addr,
                len: len as u32,
            };
            link.call(cmd, &[])
                .map(|(_, data)| data)
                .unwrap_or_default()
        };
        let image = dump::rebuild_elf(&mut read, base)?;
        let short = path.rsplit('/').next().unwrap_or("").to_string();
        let name = match short.as_str() {
            "" => format!("{pid}-{base:x}.so"),
            s if s.ends_with(".so") || s.contains(".so.") => format!("{pid}-{base:x}-{s}"),
            s => format!("{pid}-{base:x}-{s}.so"),
        };
        let saved = self.save(&name, &image.data)?;
        let what = if short.is_empty() {
            "The library in memory that is no file".to_string()
        } else {
            short
        };
        let mut out = format!(
            "Saved {what}, a {}-bit ELF file of {} in {} parts, to {saved}.\n",
            image.bits,
            size_text(image.data.len() as u64),
            image.segments
        );
        if image.missing > 0 {
            let _ = writeln!(
                out,
                "{} of its parts could not be read and are zeros.",
                size_text(image.missing)
            );
        }
        if image.restored > 0 {
            let _ = writeln!(
                out,
                "{} addresses in its table of dynamic links had been moved by the loader and \
                 were put back.",
                image.restored
            );
        }
        let _ = write!(
            out,
            "It has no section headers; open it by its program headers. Its code and data are \
             as they are in memory now, so pointers the loader or the program filled in point \
             into this process: set the image base to {} for them to line up.",
            hex(image.bias)
        );
        Ok(out)
    }

    fn changed_code(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let max = number(args, "max")?.unwrap_or(50).clamp(1, 1000) as u32;
        let cmd = Command::ChangedCode {
            pid,
            module: text(args, "module").map(str::to_string),
            max,
        };
        let (reply, payload) = self.link()?.call(cmd, &[]).map_err(outdated)?;
        let Reply::ChangedCode {
            compared,
            changes,
            unfiled,
            unreadable,
            truncated,
        } = reply
        else {
            return Err("unexpected reply".into());
        };
        let regions = self.regions(pid)?;
        let short = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
        let mut files: Vec<&str> = compared.iter().map(|c| c.path.as_str()).collect();
        files.sort_unstable();
        files.dedup();
        let mut out = format!(
            "Compared the code of {} file{} with the files on the device: {} change{}{}.\n",
            files.len(),
            plural(files.len()),
            changes.len(),
            plural(changes.len()),
            if truncated { " (there are more)" } else { "" }
        );
        let places = self.locate(pid, &changes.iter().map(|c| c.addr).collect::<Vec<_>>())?;
        let mut bytes = payload.as_slice();
        for (change, place) in changes.iter().zip(places) {
            let len = change.len as usize;
            if bytes.len() < 2 * len {
                break;
            }
            let (was, rest) = bytes.split_at(len);
            let (now, rest) = rest.split_at(len);
            bytes = rest;
            let shown = |b: &[u8]| {
                let mut text = hex_bytes(&b[..b.len().min(32)]);
                if b.len() > 32 {
                    text.push_str(" ...");
                }
                text
            };
            let _ = writeln!(
                out,
                "\n{}  {}  {} byte{}{}",
                hex(change.addr),
                place.unwrap_or_else(|| format!(
                    "{}+{:#x}",
                    short(&change.path),
                    change.file_offset
                )),
                len,
                plural(len),
                if change.ours {
                    "  (made with write_memory)"
                } else {
                    ""
                }
            );
            let _ = writeln!(out, "    file  {}", shown(was));
            let _ = writeln!(out, "    now   {}", shown(now));
            // What runs there now, and where it leads.
            let mut leads: Vec<u64> = Vec::new();
            let cmd = Command::Disasm {
                pid,
                addr: change.addr,
                before: 0,
                count: 4,
                mode: None,
            };
            if let Ok((Reply::Instructions { instructions, .. }, _)) = self.link()?.call(cmd, &[]) {
                let end = change.addr + len as u64;
                let runs: Vec<String> = instructions
                    .iter()
                    .take_while(|insn| insn.addr < end)
                    .map(|insn| {
                        if let Some(target) = insn.target {
                            leads.push(target);
                        }
                        insn.text.clone()
                    })
                    .collect();
                if !runs.is_empty() {
                    let _ = writeln!(out, "    runs  {}", runs.join("; "));
                }
            }
            // A hook on aarch64 keeps the address it jumps to among its
            // bytes; any word there that is code is a place it may lead.
            for window in now.windows(8) {
                let value = u64::from_le_bytes(window.try_into().expect("eight bytes"));
                let code = regions
                    .iter()
                    .any(|r| r.executable() && r.start <= value && value < r.end);
                if code {
                    leads.push(value);
                }
            }
            leads.retain(|&to| to < change.addr || to >= change.addr + len as u64);
            leads.sort_unstable();
            leads.dedup();
            let named = self.locate(pid, &leads)?;
            for (to, name) in leads.iter().zip(named) {
                let region = regions.iter().find(|r| r.start <= *to && *to < r.end);
                let what = match (name, region) {
                    (Some(name), _) => name,
                    (None, Some(r))
                        if !r.path.starts_with('/') || r.path.starts_with("/memfd:") =>
                    {
                        format!("memory that is no file, {} {}", r.perms, r.path)
                    }
                    (None, Some(r)) => r.path.clone(),
                    (None, None) => "nothing mapped".into(),
                };
                let _ = writeln!(out, "    leads to {}  {what}", hex(*to));
            }
        }
        let replaced: Vec<&ComparedCode> = compared
            .iter()
            .filter(|c| c.compared > 0 && c.differing * 4 > c.compared)
            .collect();
        if !replaced.is_empty() {
            out.push_str(
                "\nCode that is not its file at all: packed or encrypted and unpacked in memory, \
                 or the file was replaced since it was loaded. dump_module saves what runs.\n",
            );
            for c in replaced {
                let _ = writeln!(
                    out,
                    "    {}  {}  {}% of {} differs",
                    hex(c.start),
                    short(&c.path),
                    c.differing * 100 / c.compared,
                    size_text(c.compared)
                );
            }
        }
        if !unfiled.is_empty() {
            let _ = writeln!(
                out,
                "\nExecutable memory that is no file ({} region{}): code made at run time, by a \
                 JIT, a hook's trampolines or an unpacker.",
                unfiled.len(),
                plural(unfiled.len())
            );
            for r in unfiled.iter().take(40) {
                let _ = writeln!(
                    out,
                    "    {}-{} {} {:>8}  {}",
                    hex(r.start),
                    hex(r.end),
                    r.perms,
                    size_text(r.len()),
                    r.path
                );
            }
            if unfiled.len() > 40 {
                out.push_str("    (more not shown)\n");
            }
        }
        if !unreadable.is_empty() {
            let _ = writeln!(
                out,
                "\nNot compared, their files cannot be read: {}",
                unreadable
                    .iter()
                    .map(|p| short(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Ok(out)
    }

    fn jni_methods(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let module = text(args, "module");
        let cmd = Command::NativeMethods {
            pid,
            module: module.map(str::to_string),
            max: 2000,
        };
        let Reply::NativeMethods { methods, truncated } =
            self.link()?.call(cmd, &[]).map_err(outdated)?.0
        else {
            return Err("unexpected reply".into());
        };
        let short = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
        let mut out = format!(
            "{} native method{} in tables for RegisterNatives{}\n",
            methods.len(),
            plural(methods.len()),
            if truncated { " (there are more)" } else { "" }
        );
        let places = self.locate(pid, &methods.iter().map(|m| m.function).collect::<Vec<_>>())?;
        let mut last_entry = None;
        for (method, place) in methods.iter().zip(places) {
            // Entries that follow one another are one table.
            let width = if method.function > u32::MAX as u64 {
                24
            } else {
                12
            };
            if last_entry.map_or(true, |last: u64| method.entry != last + width) {
                let _ = writeln!(
                    out,
                    "{} table at {}:",
                    short(&method.path),
                    hex(method.entry)
                );
            }
            last_entry = Some(method.entry);
            let _ = writeln!(
                out,
                "    {} {}  ->  {}  {}",
                method.name,
                method.signature,
                hex(method.function),
                place.unwrap_or_default()
            );
        }
        // And those named after their method.
        let cmd = Command::FindSymbols {
            pid,
            query: "Java_".into(),
            max: 2000,
            only: Some(SymbolType::Function),
        };
        if let Reply::Symbols { symbols, .. } = self.ask(cmd)? {
            let named: Vec<_> = symbols
                .iter()
                .filter(|s| s.name.starts_with("Java_"))
                .filter(|s| module.map_or(true, |m| s.module.contains(m)))
                .collect();
            let _ = writeln!(
                out,
                "\n{} native method{} by name (Java_ functions)",
                named.len(),
                plural(named.len())
            );
            for symbol in named.iter().take(500) {
                let _ = writeln!(
                    out,
                    "    {}  ->  {}  {}!{}",
                    java_name(&symbol.name),
                    hex(symbol.addr),
                    symbol.module,
                    symbol.name
                );
            }
        }
        Ok(out)
    }

    fn imports(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let module = text(args, "module").ok_or("module is required")?;
        let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
        let filter = text(args, "filter").map(str::to_lowercase);
        let cmd = Command::Imports {
            pid,
            module: module.to_string(),
        };
        let Reply::Imports { path, imports } = self.link()?.call(cmd, &[]).map_err(outdated)?.0
        else {
            return Err("unexpected reply".into());
        };
        let short = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
        let mut out = String::new();
        let mut elsewhere = 0;
        let mut listed = 0;
        for import in &imports {
            if filter
                .as_ref()
                .is_some_and(|f| !import.name.to_lowercase().contains(f))
            {
                continue;
            }
            let verdict = import_verdict(import, &path);
            let redirected = verdict.is_some();
            elsewhere += redirected as usize;
            if !redirected && !all {
                continue;
            }
            listed += 1;
            if listed > 500 {
                continue;
            }
            let leads = match &import.target {
                Some(symbol) if symbol.offset == 0 => format!("{}!{}", symbol.module, symbol.name),
                Some(symbol) => format!("{}!{}+{:#x}", symbol.module, symbol.name, symbol.offset),
                None if import.target_path.is_empty() => "nothing mapped".into(),
                None => short(&import.target_path),
            };
            let _ = writeln!(
                out,
                "{}  {:<28} -> {}  {leads}{}",
                hex(import.slot),
                import.name,
                hex(import.value),
                verdict
                    .map(|why| format!("   << {why}"))
                    .unwrap_or_default()
            );
        }
        if listed > 500 {
            out.push_str("(more not shown; use filter)\n");
        }
        let head = format!(
            "{} takes {} address{} from other files; {elsewhere} lead{} somewhere other than \
             the name says.\n",
            short(&path),
            imports.len(),
            if imports.len() == 1 { "" } else { "es" },
            if elsewhere == 1 { "s" } else { "" }
        );
        Ok(head + &out)
    }

    fn functions(&mut self, args: &Value) -> Outcome {
        const SHOWN: usize = 200;
        let pid = pid(args)?;
        let module = text(args, "module").ok_or("module is required")?;
        let filter = text(args, "filter").map(str::to_lowercase);
        let unnamed = args
            .get("unnamed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let by_size = match text(args, "sort") {
            None | Some("address") => false,
            Some("size") => true,
            Some(other) => return Err(format!("sort is address or size, not {other}")),
        };
        let max = args
            .get("max")
            .and_then(Value::as_u64)
            .unwrap_or(SHOWN as u64)
            .clamp(1, 10_000) as usize;
        // Every function is asked for: the sorting and the filter are done here.
        let cmd = Command::Functions {
            pid,
            module: module.to_string(),
            max: 10_000,
        };
        let Reply::Functions {
            path,
            mut functions,
            total,
        } = self.link()?.call(cmd, &[]).map_err(outdated)?.0
        else {
            return Err("unexpected reply".into());
        };
        let named = functions.iter().filter(|f| f.name.is_some()).count();
        let read = functions.len();
        functions.retain(|f| match (&f.name, &filter) {
            (Some(_), _) if unnamed => false,
            (None, Some(_)) => false,
            (Some(name), Some(filter)) => name.to_lowercase().contains(filter),
            _ => true,
        });
        if by_size {
            functions.sort_by(|a, b| b.len.cmp(&a.len).then(a.addr.cmp(&b.addr)));
        }
        let short = path.rsplit('/').next().unwrap_or(&path);
        let mut out = format!(
            "{short} has {total} function{}; of the {read} read, {named} are named.\n",
            plural(total as usize),
        );
        if filter.is_some() || unnamed {
            let _ = writeln!(out, "{} match.", functions.len());
        }
        for f in functions.iter().take(max) {
            let size = if f.len == 0 {
                "?".to_string()
            } else {
                f.len.to_string()
            };
            let _ = writeln!(
                out,
                "{}  {size:>7}  {}",
                hex(f.addr),
                f.name.as_deref().unwrap_or("(no name)")
            );
        }
        if functions.len() > max {
            let _ = writeln!(
                out,
                "({} more not shown; raise max or use filter)",
                functions.len() - max
            );
        }
        Ok(out)
    }

    /// The function `addr` lies in, as its file lists it: its start, its
    /// length and its name.
    fn function_around(
        &mut self,
        pid: i32,
        addr: u64,
    ) -> Result<(u64, u64, Option<String>), String> {
        let regions = self.regions(pid)?;
        let region = regions
            .iter()
            .find(|r| r.start <= addr && addr < r.end)
            .ok_or_else(|| format!("{} is not mapped", hex(addr)))?;
        if !region.path.starts_with('/') {
            return Err(format!(
                "{} is in memory that is no file ({}): no table says where its functions are",
                hex(addr),
                if region.path.is_empty() {
                    "anonymous"
                } else {
                    &region.path
                }
            ));
        }
        let cmd = Command::Functions {
            pid,
            module: region.path.clone(),
            max: 10_000,
        };
        let Reply::Functions { functions, .. } = self.link()?.call(cmd, &[]).map_err(outdated)?.0
        else {
            return Err("unexpected reply".into());
        };
        let index = functions.partition_point(|f| f.addr <= addr);
        let found = index
            .checked_sub(1)
            .map(|i| &functions[i])
            .filter(|f| f.len > 0 && addr - f.addr < f.len)
            .ok_or_else(|| {
                format!(
                    "no function of {} is known to hold {}",
                    region.path,
                    hex(addr)
                )
            })?;
        Ok((found.addr, found.len, found.name.clone()))
    }

    fn calls(&mut self, args: &Value) -> Outcome {
        /// Most instructions read of one function.
        const MOST: u64 = 20_000;
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let (start, len, name) = self.function_around(pid, addr)?;
        let end = start + len;
        // What each target is called, how often, and where first.
        let mut direct: Vec<(u64, Option<SymbolRef>, usize, u64, bool)> = Vec::new();
        let mut indirect: Vec<(u64, String)> = Vec::new();
        let mut at = start;
        let mut read = 0;
        while at < end && read < MOST {
            let cmd = Command::Disasm {
                pid,
                addr: at,
                before: 0,
                count: 1024,
                mode: None,
            };
            let Reply::Instructions { instructions, .. } = self.link()?.call(cmd, &[])?.0 else {
                return Err("unexpected reply".into());
            };
            let Some(last) = instructions.last() else {
                break;
            };
            let next = last.addr + last.len as u64;
            for insn in instructions.into_iter().take_while(|i| i.addr < end) {
                read += 1;
                // A jump out of the function is a call that does not return here.
                let leaves = insn.kind == InstructionKind::Jump
                    && insn.target.is_some_and(|t| t < start || t >= end);
                if insn.kind != InstructionKind::Call && !leaves {
                    continue;
                }
                match insn.target {
                    Some(target) => match direct.iter_mut().find(|d| d.0 == target) {
                        Some(seen) => seen.2 += 1,
                        None => direct.push((target, insn.target_symbol, 1, insn.addr, leaves)),
                    },
                    None if insn.kind == InstructionKind::Call => {
                        indirect.push((insn.addr, insn.text))
                    }
                    None => {}
                }
            }
            if next <= at {
                break;
            }
            at = next;
        }
        let title = match &name {
            Some(name) => format!("{name} at {}", hex(start)),
            None => format!("the function at {}", hex(start)),
        };
        let mut out = format!(
            "{title}, {len} bytes, calls {} function{}",
            direct.len(),
            plural(direct.len())
        );
        if !indirect.is_empty() {
            let _ = write!(
                out,
                " and makes {} call{} through a register",
                indirect.len(),
                plural(indirect.len())
            );
        }
        out.push_str(":\n");
        for (target, symbol, times, first, leaves) in &direct {
            let named = match symbol {
                Some(s) if s.offset == 0 => format!("{}!{}", s.module, s.name),
                Some(s) => format!("{}!{}+{:#x}", s.module, s.name, s.offset),
                None => "(no name)".into(),
            };
            let _ = writeln!(
                out,
                "{}  {named}{}{}  first from {}",
                hex(*target),
                if *times > 1 {
                    format!("  x{times}")
                } else {
                    String::new()
                },
                if *leaves {
                    "  (jumped to, not returned from)"
                } else {
                    ""
                },
                hex(*first)
            );
        }
        for (at, text) in &indirect {
            let _ = writeln!(out, "{}  {text}", hex(*at));
        }
        if read >= MOST {
            let _ = writeln!(out, "(only the first {MOST} instructions were read)");
        }
        Ok(out)
    }

    fn find_dex(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let only = match args.get("address").filter(|v| !v.is_null()) {
            Some(value) => Some(self.address(pid, Some(value))?),
            None => None,
        };
        let filter = text(args, "filter");
        let save = args.get("save").and_then(Value::as_bool).unwrap_or(false);
        let regions = self.regions(pid)?;
        let path_at = |addr: u64| {
            regions
                .iter()
                .find(|r| r.start <= addr && addr < r.end)
                .map_or("", |r| r.path.as_str())
        };
        let mut starts = Vec::new();
        match only {
            Some(addr) => starts.push(addr),
            None => {
                for magic in [&b"dex\n0"[..], b"cdex0"] {
                    let cmd = Command::Scan {
                        pid,
                        writable_only: false,
                        max_matches: 10_000,
                    };
                    if let Reply::Matches { addrs, .. } = self.link()?.call(cmd, magic)?.0 {
                        starts.extend(addrs);
                    }
                }
            }
        }
        starts.sort_unstable();
        starts.dedup();
        let mut found = Vec::new();
        for start in starts {
            let path = path_at(start).to_string();
            // The heap, anonymous memory, or a file that exists only in memory.
            let anon = !path.starts_with('/')
                || path.starts_with("/memfd:")
                || path.starts_with("/dev/ashmem");
            let wanted = match filter {
                Some("anon") => anon,
                Some(filter) => path.contains(filter),
                None => true,
            };
            if !wanted {
                continue;
            }
            let head = self.read_out(pid, start, dump::DEX_HEADER as u64)?;
            if head.missing > 0 {
                continue;
            }
            if let Some(dex) = dump::dex_header(&head.data) {
                found.push((start, dex, path, anon));
            }
        }
        if found.is_empty() {
            return Ok(match only {
                Some(addr) => format!("There is no dex header at {}.", hex(addr)),
                None => "No dex file was found in this process's memory.".into(),
            });
        }
        // What the app unpacked itself first, then its own files, then the system's.
        found.sort_by_key(|(start, _, path, anon)| (!anon, system_path(path), *start));
        let mut out = format!("{} dex file{}\n", found.len(), plural(found.len()));
        let mut left_out = 0;
        let mut saved_count = 0;
        for (start, dex, path, anon) in &found {
            let kind = if dex.compact { "cdex" } else { "dex" };
            let place = if *anon {
                format!("{path} (memory that is no file)")
            } else {
                path.clone()
            };
            let _ = write!(
                out,
                "{}  {:>7}  {kind} {}  {}",
                hex(*start),
                size_text(dex.size as u64),
                dex.version,
                place.trim()
            );
            if save {
                if only.is_none() && filter.is_none() && system_path(path) {
                    left_out += 1;
                    out.push('\n');
                    continue;
                }
                let bytes = self.read_out(pid, *start, dex.size as u64)?;
                let name = format!("{pid}-{start:x}.{kind}");
                let saved = self.save(&name, &bytes.data)?;
                saved_count += 1;
                let sum = if dex.compact {
                    String::new()
                } else if dump::dex_checksum(&bytes.data) == dex.checksum {
                    ", checksum holds".into()
                } else {
                    ", checksum differs: changed since it was made".into()
                };
                let _ = write!(out, "\n    saved to {saved}{sum}");
                if bytes.missing > 0 {
                    let _ = write!(out, ", {} unreadable as zeros", size_text(bytes.missing));
                }
            }
            out.push('\n');
        }
        if save {
            let _ = writeln!(out, "{saved_count} saved.");
        }
        if left_out > 0 {
            let _ = writeln!(
                out,
                "{left_out} of the system's own were not saved; name them with filter or address \
                 to save them."
            );
        }
        if found.iter().any(|(_, dex, ..)| dex.compact) {
            out.push_str(
                "A cdex is compact dex, which Android 9 and 10 keep in .vdex files: its shared \
                 data lies outside it, so most tools need the whole .vdex instead.\n",
            );
        }
        Ok(out)
    }

    fn listing(
        &mut self,
        pid: i32,
        addr: u64,
        before: u32,
        count: u32,
        mode: Option<CodeMode>,
    ) -> Outcome {
        let cmd = Command::Disasm {
            pid,
            addr,
            before,
            count,
            mode,
        };
        let (reply, bytes) = self.link()?.call(cmd, &[])?;
        let Reply::Instructions {
            instructions,
            mode: read_as,
        } = reply
        else {
            return Err("unexpected reply".into());
        };
        let pc = self
            .link()?
            .targets
            .get(&pid)
            .and_then(|t| t.stop.as_ref())
            .map(|s| s.pc);
        let breakpoints = match self.ask(Command::Breakpoints { pid }) {
            Ok(Reply::Breakpoints { addrs, .. }) => addrs,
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
                refers,
                ..
            } = insn;
            if let Some(symbol) = symbol {
                if symbol.module != module {
                    module = symbol.module.clone();
                    let _ = writeln!(out, "; {module}");
                }
                if symbol.offset == 0 {
                    let _ = writeln!(out, "{}:", symbol.name);
                } else if out.lines().count() <= 1 {
                    // A listing that starts inside a function says which.
                    let _ = writeln!(out, "{}+{:#x}:", symbol.name, symbol.offset);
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
            // What the operand leads to says more than where it is.
            match (refers, target_symbol) {
                (Some(Refers::String { text, wide, cut }), _) => {
                    let _ = write!(
                        out,
                        "    ; {}\"{text}{}\"",
                        if *wide { "u" } else { "" },
                        if *cut { "…" } else { "" }
                    );
                }
                (Some(Refers::Pointer { addr, symbol }), _) => {
                    let name = symbol.as_ref().map_or_else(|| hex(*addr), symbol_label);
                    let _ = write!(out, "    ; -> {name}");
                }
                (None, Some(target)) => {
                    let _ = write!(out, "    ; {}", symbol_label(target));
                }
                (None, None) => {}
            }
            out.push('\n');
        }
        if pc.is_some() || !breakpoints.is_empty() {
            out.push_str("(=> is where the thread is, * is a breakpoint)\n");
        }
        // Nothing in the bytes says which encoding they are in, so a
        // listing that makes no sense may just have been read as the other.
        match read_as {
            Some(CodeMode::Thumb) => out.push_str(
                "(32-bit ARM code, read as Thumb; if it makes no sense, try mode \"arm\")\n",
            ),
            Some(CodeMode::Arm) => out.push_str(
                "(32-bit ARM code, read as ARM; if it makes no sense, try mode \"thumb\")\n",
            ),
            None => {}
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
        self.listing(pid, addr, before, count, code_mode(args)?)
    }

    fn find_symbols(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let query = text(args, "query").ok_or("query is required")?.to_string();
        let max = number(args, "max")?.unwrap_or(40).clamp(1, 500) as u32;
        let only = match text(args, "kind") {
            None => None,
            Some("function") => Some(SymbolType::Function),
            Some("data") => Some(SymbolType::Data),
            Some(other) => return Err(format!("kind must be function or data, not {other}")),
        };
        let Reply::Symbols { symbols, truncated } = self.ask(Command::FindSymbols {
            pid,
            query,
            max,
            only,
        })?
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
            let kind = match s.kind {
                SymbolType::Function => "func",
                SymbolType::Data => "data",
            };
            let _ = writeln!(
                out,
                "{}  {:>6}  {kind}  {}!{}",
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
        self.check_process(pid, "attach to")?;
        let Reply::Threads { threads } = self.ask(Command::Attach { pid })? else {
            return Err("unexpected reply".into());
        };
        let stopped = self.now_stopped(pid, threads.len())?;
        Ok(match self.frozen_note(pid) {
            "" => format!("Attached to {stopped}"),
            note => format!("Attached to {stopped}\n\n{note}"),
        })
    }

    fn launch(&mut self, args: &Value) -> Outcome {
        let package = args
            .get("package")
            .and_then(Value::as_str)
            .ok_or("package is required")?
            .to_string();
        if !self.guard.system && KEPT_PACKAGES.contains(&package.as_str()) {
            return Err(format!(
                "Refused to restart {package}: the device, or access to it, depends on this \
                 app. Only the person who started this server can allow it, with --allow-system."
            ));
        }
        let launched = self.ask(Command::Launch {
            package: package.clone(),
        })?;
        let Reply::Launched { pid, threads } = launched else {
            return Err("unexpected reply".into());
        };
        let stopped = self.now_stopped(pid, threads.len())?;
        Ok(format!(
            "Started {package} as process {stopped}\nNothing of the app is loaded yet: \
             its libraries appear once it runs."
        ))
    }

    /// Takes note of a process the debugger has just been put on, and says
    /// where it stands.
    fn now_stopped(&mut self, pid: i32, threads: usize) -> Outcome {
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid: pid })? else {
            return Err("unexpected reply".into());
        };
        let stop = StopInfo {
            tid: pid,
            reason: StopReason::Interrupt,
            signal: 0,
            pc: regs.pc,
            addr: None,
            sender: None,
            delivered: Vec::new(),
        };
        let target = self.link()?.targets.entry(pid).or_default();
        *target = Default::default();
        target.tid = pid;
        target.stop = Some(stop.clone());
        let place = self.describe_stop(pid, &stop)?;
        Ok(format!(
            "{pid} ({threads} thread{}, {}). The process is now stopped.\n{place}",
            if threads == 1 { "" } else { "s" },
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
            (false, _) => match self.frozen_note(pid) {
                "" => out.push_str("Running."),
                note => out.push_str(note),
            },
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
        if let Reply::Breakpoints { addrs, details } = self.ask(Command::Breakpoints { pid })? {
            let places = self.locate(pid, &addrs)?;
            let _ = write!(out, "\n\n{} breakpoints", addrs.len());
            for (addr, place) in addrs.iter().zip(places) {
                let _ = write!(out, "\n  {}  {}", hex(*addr), place.unwrap_or_default());
                // A daemon from before breakpoints had rules tells of none.
                if let Some(info) = details.iter().find(|info| info.addr == *addr) {
                    let _ = write!(out, "\n      {}", rule_text(info));
                }
            }
            self.keep_rules(pid, &details)?;
            let unread = self.link()?.targets.get(&pid).map_or(0, |t| t.hits.len());
            if unread > 0 {
                let _ = write!(
                    out,
                    "\n  {unread} line{} noted and not read yet: see breakpoint_log",
                    if unread == 1 { "" } else { "s" }
                );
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
        // A daemon from before the signals could be chosen says nothing here.
        if let Ok(Reply::Signals { stop }) = self.ask(Command::Signals { pid, stop: None }) {
            let _ = write!(out, "\n\n{}", stops_for(&stop));
        }
        Ok(out)
    }

    fn diagnostics(&mut self, args: &Value) -> Outcome {
        let pid = number(args, "pid")?.map(|pid| pid as i32);
        let Reply::Diagnostics { patience, followed } = self.ask(Command::Diagnostics { pid })?
        else {
            return Err("unexpected reply".into());
        };
        let mut out = String::from(
            "What the debugger noted, oldest first: sessions begun and ended and why, how \
             Android's services are reached, and what passed between it and Android about \
             apps that do not respond:\n",
        );
        for line in &patience {
            let _ = writeln!(out, "  {line}");
        }
        let Some(pid) = pid else {
            return Ok(out);
        };
        if followed.is_empty() {
            let _ = write!(out, "\nNo step out of process {pid} has been followed.");
            return Ok(out);
        }
        let places = self.locate(pid, &followed)?;
        let _ = writeln!(
            out,
            "\nThe last {} instructions the latest step out of process {pid} went through:",
            followed.len()
        );
        for (addr, place) in followed.iter().zip(places) {
            let _ = writeln!(out, "  {}  {}", hex(*addr), place.unwrap_or_default());
        }
        Ok(out)
    }

    fn registers(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let tid = self.tid(pid, args)?;
        let Reply::Regs { regs } = self.ask(Command::Regs { pid, tid })? else {
            return Err("unexpected reply".into());
        };
        let narrow = regs.arch == "arm";
        // On 32-bit ARM the lowest bit of a code address only says which
        // instruction set is in use there; the place is without it.
        let values: Vec<u64> = regs
            .values
            .iter()
            .map(|r| match (narrow, r.name.as_str()) {
                (true, "lr") => r.value & !1,
                _ => r.value,
            })
            .collect();
        let places = self.locate(pid, &values)?;
        let mut out = format!("Thread {tid}, {}\n", regs.arch);
        for (register, place) in regs.values.iter().zip(places) {
            if narrow {
                let _ = write!(out, "{:>8} = {:#010x}", register.name, register.value);
            } else {
                let _ = write!(out, "{:>8} = {:#018x}", register.name, register.value);
            }
            // Small numbers that happen to be mapped low are not worth
            // naming, and the flags are not an address at all.
            let flags = matches!(register.name.as_str(), "pstate" | "cpsr" | "eflags");
            if let Some(place) = place.filter(|_| register.value > 0xffff && !flags) {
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
        let guessed = frames.iter().filter(|f| f.guessed).count();
        for (index, (frame, place)) in frames.iter().zip(places).enumerate() {
            let _ = writeln!(
                out,
                "#{index:<2} {:#014x}  {}{}",
                frame.pc,
                place.unwrap_or_else(|| "?".into()),
                if frame.guessed { "  (guessed)" } else { "" }
            );
        }
        if guessed > 0 {
            let _ = writeln!(
                out,
                "The {guessed} guessed frames were found by searching the stack for return \
                 addresses, because the code before them says nothing about its caller. \
                 Some may be leftovers of calls that ended long ago."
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
        // A 32-bit thread keeps words of four bytes on its stack.
        let width = if regs.arch == "arm" { 4 } else { 8 };
        let cmd = Command::ReadMem {
            pid,
            addr: regs.sp,
            len: (words as usize * width) as u32,
        };
        let (_, data) = self.link()?.call(cmd, &[])?;
        let values: Vec<u64> = data
            .chunks_exact(width)
            .map(|c| c.iter().rev().fold(0, |all, byte| all << 8 | *byte as u64))
            .collect();
        let mut places = self.locate(pid, &values)?;
        if width == 4 {
            // An odd word that leads into a function is a return address
            // into Thumb code, where the lowest bit is not part of the
            // place: named without it, it reads as in the backtrace.
            let even: Vec<u64> = values.iter().map(|v| v & !1).collect();
            for ((value, place), plain) in
                values.iter().zip(&mut places).zip(self.locate(pid, &even)?)
            {
                if value & 1 == 1 && plain.as_ref().is_some_and(|p| p.contains('!')) {
                    *place = plain;
                }
            }
        }
        let mut out = format!("Thread {tid}, sp = {}\n", hex(regs.sp));
        for (index, (value, place)) in values.iter().zip(places).enumerate() {
            let _ = write!(out, "sp+{:#05x}  ", index * width);
            if width == 4 {
                let _ = write!(out, "{value:#010x}");
            } else {
                let _ = write!(out, "{value:#018x}");
            }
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
                        let other = self
                            .link()?
                            .targets
                            .get(&pid)
                            .and_then(|t| t.stop.as_ref())
                            .map(|s| (s.tid, s.reason));
                        if other.is_none() && kind == "out" {
                            last.push_str(
                                "\nUntil the function returns, the thread is followed through it \
                                 one instruction at a time while the other threads are held \
                                 still, so the app is as good as stopped meanwhile; only calls \
                                 the function makes run freely. After 200000 instructions \
                                 without a return the step out gives up by itself.",
                            );
                        }
                        if let Some((other, reason)) = other {
                            let whose = if other != tid {
                                format!("thread {other} stopped first")
                            } else if reason == StopReason::Interrupt && kind == "out" {
                                "the function did not return within 200000 instructions, as \
                                 one that loops for as long as its thread lives never does"
                                    .to_string()
                            } else {
                                "something else stopped it first".to_string()
                            };
                            let _ = write!(
                                last,
                                "\nThis is not the end of the step {kind} of thread {tid}: {whose}, \
                                 and the step was given up. Thread {tid} is wherever it had got to; \
                                 ask for its registers to see, and step again to go on."
                            );
                        }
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
            sender: None,
            delivered: Vec::new(),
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
        let rule = if set {
            rule(args)?
        } else {
            BreakRule::default()
        };
        let cmd = if set {
            Command::SetBreakpoint {
                pid,
                addr,
                rule: rule.clone(),
            }
        } else {
            Command::RemoveBreakpoint { pid, addr }
        };
        let Reply::Breakpoints { addrs, details } = self.ask(cmd)? else {
            return Err("unexpected reply".into());
        };
        if !rule.is_plain() && details.is_empty() {
            // A daemon from before breakpoints had rules has set one that
            // stops every time, which is not what was asked for.
            let _ = self.ask(Command::RemoveBreakpoint { pid, addr });
            return Err(
                "The debugger on the device is older than this server and knows only \
                 breakpoints that stop every time, so no breakpoint is set at this address \
                 now. Ask the person to update DroidDbg on the device to the version of this \
                 server, or set the breakpoint with an address alone."
                    .into(),
            );
        }
        let kept = details
            .iter()
            .find(|info| info.addr == addr || info.addr == addr & !1);
        if rule.changes() && kept.is_some_and(|info| !info.rule.changes()) {
            // A daemon from before hooks has set one that only notes,
            // which would leave the call as it was without a word.
            let _ = self.ask(Command::RemoveBreakpoint { pid, addr });
            return Err(
                "The debugger on the device is older than this server and cannot change a \
                 call, so no breakpoint is set at this address now. Ask the person to update \
                 DroidDbg on the device to the version of this server."
                    .into(),
            );
        }
        self.keep_rules(pid, &details)?;
        let place = self.locate(pid, &[addr])?.remove(0).unwrap_or_default();
        let mut out = format!(
            "Breakpoint {} at {} {place}. {} set in total.",
            if set { "set" } else { "removed" },
            hex(addr),
            addrs.len()
        );
        // In a 32-bit process an odd address says Thumb, and is not the place.
        let info = details
            .iter()
            .find(|info| info.addr == addr || info.addr == addr & !1)
            .filter(|_| set && !rule.is_plain());
        if let Some(info) = info {
            let _ = write!(out, "\nIt {}.", rule_text(info));
            if rule.log {
                out.push_str("\nRead what it notes with breakpoint_log.");
            }
        }
        Ok(out)
    }

    /// Keeps the rule of each breakpoint that has one: its notes are read
    /// by it, also those of a breakpoint that has removed itself since.
    fn keep_rules(&mut self, pid: i32, details: &[BreakpointInfo]) -> Result<(), String> {
        let target = self.link()?.targets.entry(pid).or_default();
        for info in details {
            if info.rule.is_plain() {
                target.rules.remove(&info.addr);
            } else {
                target.rules.insert(info.addr, info.rule.clone());
            }
        }
        Ok(())
    }

    fn breakpoint_log(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let wait = number(args, "wait_ms")?.unwrap_or(300).min(30_000);
        let max = number(args, "max")?.unwrap_or(100).clamp(1, 2000) as usize;
        let filter = text(args, "filter").map(str::to_lowercase);
        self.link()?.listen(Duration::from_millis(wait));
        // The breakpoints as they now are: how often each was reached, and
        // what became of the arrivals nothing could be made of.
        let details = match self.ask(Command::Breakpoints { pid }) {
            Ok(Reply::Breakpoints { details, .. }) => details,
            _ => Vec::new(),
        };
        self.keep_rules(pid, &details)?;
        let target = self.link()?.targets.entry(pid).or_default();
        let dropped = std::mem::take(&mut target.hits_dropped);
        let hits: Vec<HitRecord> = std::mem::take(&mut target.hits).into();
        let rules = target.rules.clone();

        let mut addrs: Vec<u64> = hits.iter().map(|hit| hit.addr).collect();
        addrs.sort_unstable();
        addrs.dedup();
        let names: HashMap<u64, String> = match addrs.is_empty() {
            true => HashMap::new(),
            false => addrs
                .iter()
                .copied()
                .zip(self.locate(pid, &addrs)?)
                .map(|(addr, place)| (addr, place.unwrap_or_else(|| hex(addr))))
                .collect(),
        };
        let noted: Vec<Captured> = hits
            .iter()
            .flat_map(|hit| {
                let returned = hit.ret.map(|value| Captured {
                    value,
                    ..Captured::default()
                });
                hit.values.iter().cloned().chain(returned)
            })
            .collect();
        let places = self.code_places(pid, &noted)?;

        let lines: Vec<String> = hits
            .iter()
            .map(|hit| {
                let mut line = format!("[{}] {} #{}", hit.tid, names[&hit.addr], hit.count);
                if let Some(ret) = hit.ret {
                    let returned = Captured {
                        value: ret,
                        ..Captured::default()
                    };
                    let _ = write!(line, " returned {}", values_text(&[returned], &[], &places));
                } else if !hit.values.is_empty() {
                    let names = rules.get(&hit.addr).map_or(&[][..], |r| &r.capture[..]);
                    let _ = write!(line, ": {}", values_text(&hit.values, names, &places));
                }
                if hit.last {
                    line.push_str("  (its last: the breakpoint has removed itself)");
                }
                line
            })
            .filter(|line| {
                filter
                    .as_ref()
                    .map_or(true, |f| line.to_lowercase().contains(f))
            })
            .collect();
        let skipped = lines.len().saturating_sub(max);
        let mut out = format!(
            "{} line{} noted",
            lines.len(),
            if lines.len() == 1 { "" } else { "s" }
        );
        if skipped > 0 {
            let _ = write!(out, ", the last {max} shown");
        }
        if dropped > 0 {
            let _ = write!(out, " ({dropped} older ones were not kept)");
        }
        out.push('\n');
        for line in &lines[skipped..] {
            out.push_str(line);
            out.push('\n');
        }
        let noting: Vec<&BreakpointInfo> = details
            .iter()
            .filter(|info| !info.rule.is_plain())
            .collect();
        if lines.is_empty() {
            match (noting.is_empty(), self.frozen_note(pid)) {
                (true, _) => out.push_str(
                    "(none: no breakpoint that notes anything is set; see set_breakpoint with log)\n",
                ),
                (false, "") => out.push_str(
                    "(none: the process may be stopped, or the breakpoints were not reached, or their conditions did not hold)\n",
                ),
                (false, note) => {
                    let _ = writeln!(out, "(none) {note}");
                }
            }
        }
        for info in noting {
            let _ = write!(out, "\n{}  {}", hex(info.addr), rule_text(info));
        }
        // A stop or an exit that came in meanwhile is worth knowing about.
        if let Some(text) = self.report(pid)? {
            let _ = write!(out, "\n\n{text}");
        }
        Ok(out)
    }

    fn signals(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let now = |server: &mut Self, stop: Option<Vec<i32>>| match server
            .ask(Command::Signals { pid, stop })
            .map_err(outdated)?
        {
            Reply::Signals { stop } => Ok(stop),
            _ => Err("unexpected reply".to_string()),
        };
        let Some(given) = text(args, "stop") else {
            return Ok(stops_for(&now(self, None)?));
        };
        let chosen = match given.trim().to_lowercase().as_str() {
            "none" => Vec::new(),
            "default" => signal::STOPPED_ON.to_vec(),
            _ => {
                let items: Vec<&str> = given
                    .split([',', ';', ' '])
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .collect();
                let changes = items
                    .iter()
                    .filter(|item| item.starts_with(['+', '-']))
                    .count();
                if changes != 0 && changes != items.len() {
                    return Err(
                        "stop either names the signals to stop for, or changes those chosen now \
                         with + or - before every name; not both at once"
                            .into(),
                    );
                }
                let mut chosen = match changes {
                    0 => Vec::new(),
                    _ => now(self, None)?,
                };
                for item in items {
                    let name = item.trim_start_matches(['+', '-']);
                    let number = signal::number(name).ok_or_else(|| {
                        format!(
                            "{name} is not a signal; give a name such as SIGSEGV, or its number"
                        )
                    })?;
                    chosen.retain(|&s| s != number);
                    if !item.starts_with('-') {
                        chosen.push(number);
                    }
                }
                chosen
            }
        };
        Ok(stops_for(&now(self, Some(chosen))?))
    }

    fn drop_signal(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        self.ask(Command::DropSignal { pid }).map_err(outdated)?;
        // The thread stands where it stood, with nothing to be given.
        let dropped = self
            .link()?
            .targets
            .get_mut(&pid)
            .and_then(|t| t.stop.as_mut())
            .filter(|stop| stop.reason == StopReason::Signal)
            .map(|stop| {
                let was = (signal::label(stop.signal), stop.tid);
                stop.reason = StopReason::Interrupt;
                stop.signal = 0;
                stop.addr = None;
                stop.sender = None;
                was
            });
        Ok(match dropped {
            Some((signal, tid)) => format!(
                "{signal} is forgotten: thread {tid} goes on without it when the process is \
                 resumed or stepped."
            ),
            None => "The signal is forgotten: its thread goes on without it.".to_string(),
        })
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

    fn strings(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let max = number(args, "max")?.unwrap_or(100).clamp(1, 2000) as usize;
        let min_len = number(args, "min_length")?.unwrap_or(5).clamp(2, 256) as u32;
        let query = text(args, "query").unwrap_or("").to_string();
        // The ranges to search, each with the name it goes by.
        let ranges: Vec<(u64, u64, String)> = match (text(args, "module"), args.get("address")) {
            (Some(module), _) => {
                let Reply::Maps { regions } = self.ask(Command::Maps { pid })? else {
                    return Err("unexpected reply".into());
                };
                let chosen: Vec<_> = regions
                    .into_iter()
                    .filter(|r| r.readable() && r.path.contains(module))
                    .map(|r| (r.start, r.len(), r.path))
                    .collect();
                if chosen.is_empty() {
                    return Err(format!(
                        "no readable region has {module} in its path; see memory_map"
                    ));
                }
                chosen
            }
            (None, Some(value)) if !value.is_null() => {
                let addr = self.address(pid, Some(value))?;
                let len = number(args, "length")?.unwrap_or(65536).max(1);
                vec![(addr, len, String::new())]
            }
            _ => return Err("give module, or address and length".into()),
        };
        let mut out = String::new();
        let mut found = 0usize;
        let mut more = false;
        for (addr, len, _) in ranges {
            if found >= max {
                more = true;
                break;
            }
            let cmd = Command::Strings {
                pid,
                addr,
                len: len.min(1 << 30),
                min_len,
                query: query.clone(),
                max: (max - found) as u32,
            };
            let Reply::Strings { strings, truncated } = self.ask(cmd)? else {
                return Err("unexpected reply".into());
            };
            more |= truncated;
            found += strings.len();
            for s in strings {
                let kind = if s.wide { "utf16" } else { "     " };
                let _ = writeln!(out, "{}  {kind}  {:?}", hex(s.addr), s.text);
            }
        }
        Ok(format!(
            "{found} string{}{}\n{out}",
            if found == 1 { "" } else { "s" },
            if more {
                " (there are more; use query or raise max)"
            } else {
                ""
            }
        ))
    }

    fn decompile(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let Reply::Pseudocode {
            entry,
            symbol,
            text,
        } = self.ask(Command::Decompile {
            pid,
            addr,
            mode: code_mode(args)?,
        })?
        else {
            return Err("unexpected reply".into());
        };
        let place = match symbol {
            Some(symbol) => format!("{} in {}", symbol.name, symbol.module),
            None => "a function with no symbol, taken to start".to_string(),
        };
        Ok(format!("// {place} at {}\n{text}\n", hex(entry)))
    }

    fn find_references(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = self.address(pid, args.get("address"))?;
        let max = number(args, "max")?.unwrap_or(100).clamp(1, 2000) as u32;
        let Reply::Refs { refs, truncated } = self.ask(Command::FindRefs { pid, addr, max })?
        else {
            return Err("unexpected reply".into());
        };
        let addrs: Vec<u64> = refs.iter().map(|r| r.addr).collect();
        let places = self.locate(pid, &addrs)?;
        let target = self.locate(pid, &[addr])?.remove(0).unwrap_or_default();
        let mut out = format!(
            "{} reference{} to {} {target}{}\n",
            refs.len(),
            if refs.len() == 1 { "" } else { "s" },
            hex(addr),
            if truncated { " (there are more)" } else { "" }
        );
        for (reference, place) in refs.iter().zip(places) {
            let kind = match reference.kind {
                RefKind::Call => "call",
                RefKind::Jump => "jump",
                RefKind::Branch => "branch",
                RefKind::Address => "address",
                RefKind::Pointer => "pointer",
            };
            let _ = writeln!(
                out,
                "{}  {kind:<7}  {}",
                hex(reference.addr),
                place.unwrap_or_default()
            );
        }
        if refs.is_empty() {
            out.push_str(
                "(nothing refers to it directly; code may reach it through a register or a table)\n",
            );
        }
        Ok(out)
    }

    fn patch_list(&mut self, pid: i32, patches: &[Patch], bytes: &[u8]) -> Outcome {
        let addrs: Vec<u64> = patches.iter().map(|p| p.addr).collect();
        let places = self.locate(pid, &addrs)?;
        let mut out = format!(
            "{} patch{} in place\n",
            patches.len(),
            if patches.len() == 1 { "" } else { "es" }
        );
        let mut offset = 0usize;
        for (patch, place) in patches.iter().zip(places) {
            let len = patch.len as usize;
            let original = bytes.get(offset..offset + len).unwrap_or(&[]);
            let current = bytes.get(offset + len..offset + 2 * len).unwrap_or(&[]);
            offset += 2 * len;
            let shown = len.min(32);
            let _ = writeln!(
                out,
                "{}  {len} byte{}  {}\n    was {}{}\n    now {}{}",
                hex(patch.addr),
                if len == 1 { "" } else { "s" },
                place.unwrap_or_default(),
                hex_bytes(&original[..shown.min(original.len())]),
                if len > shown { " ..." } else { "" },
                hex_bytes(&current[..shown.min(current.len())]),
                if len > shown { " ..." } else { "" },
            );
        }
        Ok(out)
    }

    fn patches(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let (reply, bytes) = self.link()?.call(Command::Patches { pid }, &[])?;
        let Reply::Patches { patches } = reply else {
            return Err("unexpected reply".into());
        };
        self.patch_list(pid, &patches, &bytes)
    }

    fn revert_patch(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let addr = match args.get("address") {
            Some(value) if !value.is_null() => Some(self.address(pid, Some(value))?),
            _ => None,
        };
        let (reply, bytes) = self.link()?.call(Command::RevertPatch { pid, addr }, &[])?;
        let Reply::Patches { patches } = reply else {
            return Err("unexpected reply".into());
        };
        let list = self.patch_list(pid, &patches, &bytes)?;
        Ok(match addr {
            Some(addr) => format!("The original bytes are back at {}. {list}", hex(addr)),
            None => format!("Every patch is undone. {list}"),
        })
    }

    /// Where a value search stands, from the daemon's reply about it.
    fn search_report(&mut self, pid: i32, reply: Reply, values: &[u8]) -> Outcome {
        let Reply::ScanSet {
            count,
            addrs,
            width,
            truncated,
        } = reply
        else {
            return Err("unexpected reply".into());
        };
        let float = self
            .link()?
            .targets
            .get(&pid)
            .is_some_and(|t| t.float_search);
        let places = self.locate(pid, &addrs)?;
        let mut out = format!(
            "{count} place{}{}\n",
            if count == 1 { "" } else { "s" },
            if truncated {
                " (the first search found more than it could keep; refine before trusting the count)"
            } else {
                ""
            }
        );
        let width = width as usize;
        for (index, (addr, place)) in addrs.iter().zip(places).enumerate() {
            let value = values
                .get(index * width..(index + 1) * width)
                .map(|bytes| value_text(bytes, float))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{}  = {value:<12}  {}",
                hex(*addr),
                place.unwrap_or_default()
            );
        }
        if count as usize > addrs.len() {
            let _ = writeln!(out, "({} more not listed)", count as usize - addrs.len());
        }
        match count {
            0 => out.push_str("Nothing is left; start again with value_search.\n"),
            1 => out.push_str(
                "One place left: write_memory changes it, set_watchpoint finds the code that does.\n",
            ),
            _ => out.push_str(
                "Change the value in the program, then call value_refine to narrow these down.\n",
            ),
        }
        Ok(out)
    }

    fn value_search(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let (width, kind) = value_type(text(args, "type").unwrap_or("i32"))?;
        let value = value_bytes(args, width, kind)?;
        let max = number(args, "max")?.unwrap_or(20).clamp(1, 500) as u32;
        let cmd = Command::ScanNew {
            pid,
            kind,
            writable_only: true,
            max,
        };
        let (reply, values) = self.link()?.call(cmd, &value)?;
        self.link()?.targets.entry(pid).or_default().float_search = kind == ValueKind::Float;
        self.search_report(pid, reply, &values)
    }

    fn value_refine(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let filter = match text(args, "filter").ok_or("filter is required")? {
            "equal" => ScanFilter::Equal,
            "changed" => ScanFilter::Changed,
            "unchanged" => ScanFilter::Unchanged,
            "increased" => ScanFilter::Increased,
            "decreased" => ScanFilter::Decreased,
            "any" => ScanFilter::Any,
            other => {
                return Err(format!(
                "filter must be equal, changed, unchanged, increased, decreased or any, not {other}"
            ))
            }
        };
        let max = number(args, "max")?.unwrap_or(20).clamp(1, 500) as u32;
        let value = if filter == ScanFilter::Equal {
            // The width is the search's; ask where it stands to learn it.
            let cmd = Command::ScanRefine {
                pid,
                filter: ScanFilter::Any,
                max: 1,
            };
            let Reply::ScanSet { width, .. } = self.ask(cmd)? else {
                return Err("unexpected reply".into());
            };
            let float = self
                .link()?
                .targets
                .get(&pid)
                .is_some_and(|t| t.float_search);
            let kind = if float {
                ValueKind::Float
            } else {
                ValueKind::Int
            };
            value_bytes(args, width as usize, kind)?
        } else {
            Vec::new()
        };
        let (reply, values) = self
            .link()?
            .call(Command::ScanRefine { pid, filter, max }, &value)?;
        self.search_report(pid, reply, &values)
    }

    fn trace_syscalls(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let enabled = args
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or("enabled must be true or false")?;
        let only: Vec<String> = text(args, "only")
            .unwrap_or("")
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        let cmd = Command::TraceSyscalls {
            pid,
            enabled,
            only: only.clone(),
        };
        self.ask(cmd)?;
        if !enabled {
            return Ok(format!(
                "System calls of {pid} are no longer logged. What was recorded is still in syscall_log."
            ));
        }
        let target = self.link()?.targets.entry(pid).or_default();
        target.calls.clear();
        target.calls_dropped = 0;
        let running = target.stop.is_none();
        Ok(format!(
            "Logging {} of {pid}. {}Read them with syscall_log.",
            if only.is_empty() {
                "every system call".to_string()
            } else {
                only.join(", ")
            },
            if running {
                ""
            } else {
                "The process is stopped and makes none until it is resumed. "
            }
        ))
    }

    fn syscall_log(&mut self, args: &Value) -> Outcome {
        let pid = pid(args)?;
        let wait = number(args, "wait_ms")?.unwrap_or(300).min(30_000);
        let max = number(args, "max")?.unwrap_or(100).clamp(1, 2000) as usize;
        let filter = text(args, "filter").map(str::to_lowercase);
        self.link()?.listen(Duration::from_millis(wait));
        let target = self.link()?.targets.entry(pid).or_default();
        let dropped = std::mem::take(&mut target.calls_dropped);
        let lines: Vec<String> = std::mem::take(&mut target.calls)
            .iter()
            .map(call_text)
            .filter(|line| {
                filter
                    .as_ref()
                    .map_or(true, |f| line.to_lowercase().contains(f))
            })
            .collect();
        let skipped = lines.len().saturating_sub(max);
        let mut out = format!(
            "{} system call{}",
            lines.len(),
            if lines.len() == 1 { "" } else { "s" }
        );
        if skipped > 0 {
            let _ = write!(out, ", the last {max} shown");
        }
        if dropped > 0 {
            let _ = write!(out, " ({dropped} older ones were not kept)");
        }
        out.push('\n');
        for line in &lines[skipped..] {
            out.push_str(line);
            out.push('\n');
        }
        if lines.is_empty() {
            match self.frozen_note(pid) {
                "" => out.push_str(
                    "(none: the process may be stopped, blocked, or not logged; see trace_syscalls and status)\n",
                ),
                note => {
                    let _ = writeln!(out, "(none) {note}");
                }
            }
        }
        // A stop or an exit that came in meanwhile is worth knowing about.
        if let Some(text) = self.report(pid)? {
            let _ = write!(out, "\n{text}");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_function_named_after_its_java_method_is_read_back() {
        assert_eq!(java_name("Java_com_example_Foo_bar"), "com.example.Foo.bar");
        assert_eq!(
            java_name("Java_com_ex_1ample_Foo_get_1id"),
            "com.ex_ample.Foo.get_id"
        );
        assert_eq!(
            java_name("Java_com_example_Foo_bar__Ljava_lang_String_2"),
            "com.example.Foo.bar"
        );
        assert_eq!(
            java_name("Java_com_example_Caf_000e9_go"),
            "com.example.Café.go"
        );
    }

    fn region(path: &str) -> MapRegion {
        MapRegion {
            start: 0x7000_0000,
            end: 0x7001_0000,
            perms: "rw-p".into(),
            offset: 0,
            path: path.into(),
        }
    }

    #[test]
    fn a_region_that_is_no_file_keeps_its_whole_name() {
        let label = |path: &str| region_label(&[], &region(path), 0x7000_5b78);
        assert_eq!(label("/system/lib64/libc.so"), "libc.so+0x5b78");
        assert_eq!(
            label("[anon:dalvik-/system/framework/boot.art]"),
            "[anon:dalvik-/system/framework/boot.art]+0x5b78"
        );
        assert_eq!(label("[stack]"), "[stack]+0x5b78");
        assert_eq!(label(""), "anonymous memory+0x5b78");
    }

    #[test]
    fn every_part_of_a_library_is_measured_from_the_one_base() {
        let part = |start: u64, offset: u64, path: &str| MapRegion {
            start,
            end: start + 0x1000,
            perms: "r-xp".into(),
            offset,
            path: path.into(),
        };
        let lib = "/data/app/x/lib/arm/libgame.so";
        let apk = "/data/app/x/base.apk";
        let regions = [
            part(0x7000_0000, 0, lib),
            // The code is a page further on in memory than in the file.
            part(0x7000_2000, 0x1000, lib),
            part(0x7100_0000, 0x4000, apk),
            // The same library loaded a second time.
            part(0x7200_0000, 0, lib),
            part(0x7200_2000, 0x1000, lib),
        ];
        let label = |index: usize, addr| region_label(&regions, &regions[index], addr);
        assert_eq!(label(0, 0x7000_0010), "libgame.so+0x10");
        assert_eq!(label(1, 0x7000_2010), "libgame.so+0x2010");
        assert_eq!(label(4, 0x7200_2010), "libgame.so+0x2010");
        // Its beginning is not mapped: the offset in the file.
        assert_eq!(label(2, 0x7100_0010), "base.apk+0x4010");
    }

    #[test]
    fn a_list_of_expressions_is_parted_where_it_is_meant_to_be() {
        assert_eq!(
            expressions("arg0, str(arg1) ;u32[arg2 + 8]"),
            ["arg0", "str(arg1)", "u32[arg2 + 8]"]
        );
        // Not inside a text, whatever is in it, nor inside brackets.
        assert_eq!(
            expressions(r#"str(arg0) == "a, b; \"c\", d", [x0 + (1, 2)]"#),
            [r#"str(arg0) == "a, b; \"c\", d""#, "[x0 + (1, 2)]"]
        );
        assert!(expressions(" , ;").is_empty());
    }

    #[test]
    fn a_rule_is_read_from_what_the_assistant_gave() {
        assert!(rule(&json!({"address": "open"})).unwrap().is_plain());
        let given = rule(&json!({
            "condition": " arg0 == 3 ",
            "log": true,
            "capture": "arg0, str(arg1)",
            "returns": "true",
            "skip": 2,
            "limit": "0x10",
        }))
        .unwrap();
        assert_eq!(
            given,
            BreakRule {
                condition: "arg0 == 3".into(),
                skip: 2,
                limit: 16,
                log: true,
                capture: vec!["arg0".into(), "str(arg1)".into()],
                returns: true,
                ..BreakRule::default()
            }
        );
        // A list is taken as one, too.
        let listed = rule(&json!({"capture": ["arg0", " arg1 "]})).unwrap();
        assert_eq!(listed.capture, ["arg0", "arg1"]);
        assert!(rule(&json!({"log": 1})).unwrap_err().contains("log"));
        assert!(rule(&json!({"capture": 5})).is_err());
        let many = vec!["arg0"; MAX_CAPTURES + 1].join(",");
        assert!(rule(&json!({"capture": many}))
            .unwrap_err()
            .contains("at most"));
    }

    #[test]
    fn a_hook_is_read_and_lets_the_process_run_on() {
        let hook = rule(&json!({
            "set": "arg0 = arg1, arg1 = arg0",
            "set_on_return": ["ret = 1"],
        }))
        .unwrap();
        assert_eq!(hook.set, ["arg0 = arg1", "arg1 = arg0"]);
        assert_eq!(hook.on_return, ["ret = 1"]);
        assert!(hook.log && hook.changes() && !hook.return_at_once);
        // Asked to stop, it does.
        let stopping = rule(&json!({"set": "x0 = 0", "log": false})).unwrap();
        assert!(!stopping.log);
        let at_once = rule(&json!({"return_at_once": true})).unwrap();
        assert!(at_once.return_at_once && at_once.log);
        assert!(rule(&json!({"set": 3})).unwrap_err().contains("set"));
        // Nothing changes, nothing is a hook.
        assert!(!rule(&json!({"capture": "arg0"})).unwrap().changes());
    }

    #[test]
    fn what_a_breakpoint_noted_is_put_the_way_it_is_meant() {
        assert_eq!(noted_number(7), "7");
        assert_eq!(noted_number(0xffff), "65535");
        assert_eq!(noted_number(0x1_0000), "0x10000");
        assert_eq!(noted_number(u64::MAX), "-1");
        assert_eq!(noted_number(-22i64 as u64), "-22");
        assert_eq!(noted_number(0xffff_ff80_0000_1000), "0xffffff8000001000");

        let number = |value| Captured {
            value,
            ..Captured::default()
        };
        let values = [
            number(3),
            Captured {
                value: 0x7000,
                text: Some("a \"b\"\n".into()),
                error: None,
            },
            Captured {
                value: 0,
                text: None,
                error: Some("cannot read memory at 0x0".into()),
            },
            number(0xb400_0071_0000_1234),
        ];
        let names: Vec<String> = ["arg0", "str(arg1)", "[0]", "caller"]
            .map(String::from)
            .to_vec();
        // What a tagged pointer points at is looked up without its tag.
        let places = HashMap::from([(0x71_0000_1234, "libgame.so!update+0x44".to_string())]);
        assert_eq!(
            values_text(&values, &names, &places),
            "arg0 = 3, str(arg1) = \"a \\\"b\\\"\\n\", [0] = <cannot read memory at 0x0>, \
             caller = 0xb400007100001234 (libgame.so!update+0x44)"
        );
        // Without the names they go by, the values alone.
        assert_eq!(values_text(&values[..1], &names, &places), "3");
    }

    #[test]
    fn a_tagged_pointer_is_looked_up_without_its_tag() {
        assert_eq!(untagged(0xb400_0071_bbf9_c148), 0x0000_0071_bbf9_c148);
        assert_eq!(untagged(0x0000_0071_bbf9_c148), 0x0000_0071_bbf9_c148);
        // The kernel's own addresses are not tagged ones.
        assert_eq!(untagged(0xffff_ff80_0000_1000), 0xffff_ff80_0000_1000);
    }
}
