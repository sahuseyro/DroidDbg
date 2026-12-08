use serde::{Deserialize, Serialize};

/// Client → daemon. `id` is echoed back in the matching [`Response`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub cmd: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Command {
    /// Version and capability handshake.
    Hello {},
    ListProcesses {},
    Maps {
        pid: i32,
    },
    /// Reply payload holds the bytes that could be read.
    ReadMem {
        pid: i32,
        addr: u64,
        len: u32,
    },
    /// Frame payload holds the bytes to write.
    WriteMem {
        pid: i32,
        addr: u64,
    },
    /// Frame payload holds the byte pattern to search for.
    Scan {
        pid: i32,
        #[serde(default)]
        writable_only: bool,
        #[serde(default = "default_max_matches")]
        max_matches: u32,
    },
    /// Attach to every thread of the process and stop it.
    Attach {
        pid: i32,
    },
    Detach {
        pid: i32,
    },
    Threads {
        pid: i32,
    },
    Regs {
        pid: i32,
        tid: i32,
    },
    /// Changes one register of a stopped thread and replies with them all.
    SetReg {
        pid: i32,
        tid: i32,
        name: String,
        value: u64,
    },
    /// The chain of calls that led a stopped thread to where it is.
    Backtrace {
        pid: i32,
        tid: i32,
        #[serde(default = "default_max_frames")]
        max: u32,
    },
    /// Stops the target when `len` bytes at `addr` are accessed. Replies
    /// with the watchpoints now set.
    SetWatchpoint {
        pid: i32,
        addr: u64,
        /// 1, 2, 4 or 8; `addr` must be a multiple of it.
        len: u8,
        #[serde(default)]
        access: WatchAccess,
    },
    RemoveWatchpoint {
        pid: i32,
        addr: u64,
    },
    Watchpoints {
        pid: i32,
    },
    /// Stop all threads. Replies once every thread is stopped.
    Interrupt {
        pid: i32,
    },
    /// Resume all stopped threads. Later stops arrive as [`Event`]s.
    Continue {
        pid: i32,
    },
    /// Execute one instruction on `tid` while the other threads stay stopped.
    Step {
        pid: i32,
        tid: i32,
    },
    /// Like `Step`, but a call runs until it returns. Replies `Stopped`
    /// when the step is already over, otherwise `Done`, and the stop
    /// arrives as an [`Event`].
    StepOver {
        pid: i32,
        tid: i32,
    },
    /// Runs `tid` until the function it is in has returned. Replies at
    /// once; the stop arrives as an [`Event`].
    StepOut {
        pid: i32,
        tid: i32,
    },
    /// Resumes all threads until one of them reaches `addr`.
    RunTo {
        pid: i32,
        addr: u64,
    },
    /// Replies with the breakpoints now set.
    SetBreakpoint {
        pid: i32,
        addr: u64,
    },
    RemoveBreakpoint {
        pid: i32,
        addr: u64,
    },
    Breakpoints {
        pid: i32,
    },
    /// Disassembles `count` instructions starting at `addr`, preceded by up
    /// to `before` instructions that end exactly there. The reply payload
    /// holds the instructions' bytes, one after another.
    Disasm {
        pid: i32,
        addr: u64,
        #[serde(default)]
        before: u32,
        count: u32,
    },
    /// Names the symbol each address belongs to.
    Symbolize {
        pid: i32,
        addrs: Vec<u64>,
    },
    /// Symbols whose name contains `query`, best matches first.
    FindSymbols {
        pid: i32,
        query: String,
        #[serde(default = "default_max_symbols")]
        max: u32,
    },
}

fn default_max_matches() -> u32 {
    1000
}

fn default_max_symbols() -> u32 {
    100
}

fn default_max_frames() -> u32 {
    64
}

/// Daemon → client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Response(Response),
    Event(Event),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Reply>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Hello {
        protocol: u32,
        daemon_version: String,
        arch: String,
        pid: i32,
        uid: u32,
        /// Kernel release, as `uname -r` prints it.
        #[serde(default)]
        kernel: String,
        /// `enforcing`, `permissive` or `disabled`.
        #[serde(default)]
        selinux: String,
    },
    Processes {
        processes: Vec<ProcessInfo>,
    },
    Maps {
        regions: Vec<MapRegion>,
    },
    /// The bytes are in the frame payload.
    Data {
        addr: u64,
    },
    Written {
        len: u32,
    },
    Matches {
        addrs: Vec<u64>,
        truncated: bool,
    },
    Threads {
        threads: Vec<ThreadInfo>,
    },
    Regs {
        regs: Registers,
    },
    Stopped {
        stop: StopInfo,
    },
    Breakpoints {
        addrs: Vec<u64>,
    },
    /// The instructions' bytes are in the frame payload.
    Instructions {
        instructions: Vec<Instruction>,
    },
    /// One entry per requested address, `None` where nothing is known.
    Names {
        names: Vec<Option<SymbolRef>>,
    },
    Symbols {
        symbols: Vec<SymbolInfo>,
        truncated: bool,
    },
    /// Innermost frame first.
    Frames {
        frames: Vec<StackFrame>,
    },
    Watchpoints {
        watchpoints: Vec<Watchpoint>,
    },
    Done {},
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// A thread stopped on its own; all other threads were stopped too.
    Stopped { pid: i32, stop: StopInfo },
    /// The process is gone and the debug session is closed.
    Exited { pid: i32, status: ExitStatus },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorInfo {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    NoSuchProcess,
    PermissionDenied,
    NotAttached,
    AlreadyAttached,
    /// The thread must be stopped for this request.
    NotStopped,
    MemoryFault,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    /// Kernel task name (`comm`), at most 15 characters.
    pub name: String,
    /// First `argv` entry; on Android this is the package name for apps.
    pub cmdline: String,
    /// Resident memory in KiB; 0 for kernel threads.
    #[serde(default)]
    pub rss_kb: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MapRegion {
    pub start: u64,
    pub end: u64,
    /// Four characters as in `/proc/pid/maps`, for example `r-xp`.
    pub perms: String,
    pub offset: u64,
    pub path: String,
}

impl MapRegion {
    pub fn readable(&self) -> bool {
        self.perms.starts_with('r')
    }
    pub fn writable(&self) -> bool {
        self.perms.as_bytes().get(1) == Some(&b'w')
    }
    pub fn executable(&self) -> bool {
        self.perms.as_bytes().get(2) == Some(&b'x')
    }
    pub fn len(&self) -> u64 {
        self.end - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadInfo {
    pub tid: i32,
    pub name: String,
    pub stopped: bool,
}

/// Register set in display order. Names depend on `arch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Registers {
    pub arch: String,
    pub pc: u64,
    pub sp: u64,
    pub values: Vec<Register>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Register {
    pub name: String,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StopInfo {
    pub tid: i32,
    pub reason: StopReason,
    /// Signal number for `Signal` stops, otherwise 0.
    pub signal: i32,
    pub pc: u64,
    /// For `Watchpoint` stops, the address of the watchpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<u64>,
}

/// One call in a backtrace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StackFrame {
    /// Where the frame is executing: the program counter for the innermost
    /// frame, the return address for the others.
    pub pc: u64,
    /// The stack pointer the frame had when it made its call.
    pub sp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watchpoint {
    pub addr: u64,
    pub len: u8,
    pub access: WatchAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchAccess {
    /// Stop when the bytes are written.
    #[default]
    Write,
    /// Stop when they are read or written.
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Stopped on request.
    Interrupt,
    /// A step finished, or the target ran into a trap instruction of its own.
    Trap,
    /// A breakpoint was reached; `pc` is its address.
    Breakpoint,
    /// Watched memory was accessed; the access has already happened and
    /// `pc` is past the instruction that made it.
    Watchpoint,
    /// A signal is about to be delivered; it is passed on at the next resume.
    Signal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Instruction {
    pub addr: u64,
    /// Length in bytes.
    pub len: u8,
    /// Mnemonic and operands, with branch targets as absolute addresses.
    pub text: String,
    pub kind: InstructionKind,
    /// Where a direct branch or call goes, or the address a pc-relative
    /// operand refers to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    /// The symbol this instruction belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_symbol: Option<SymbolRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionKind {
    Other,
    Call,
    /// Unconditional jump.
    Jump,
    /// Conditional jump.
    Branch,
    Return,
    /// Bytes that do not decode to an instruction.
    Invalid,
}

/// An address expressed as a symbol plus an offset into it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolRef {
    /// File name of the module, without its directory.
    pub module: String,
    /// Demangled symbol name.
    pub name: String,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub module: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ExitStatus {
    Code(i32),
    Signal(i32),
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_json_shape() {
        let req = Request {
            id: 7,
            cmd: Command::ReadMem {
                pid: 42,
                addr: 0x7fff_0000_1000,
                len: 16,
            },
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"id": 7, "method": "read_mem", "pid": 42, "addr": 0x7fff_0000_1000u64, "len": 16})
        );
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), req);
    }

    #[test]
    fn unit_like_command_roundtrip() {
        let req: Request = serde_json::from_str(r#"{"id":1,"method":"hello"}"#).unwrap();
        assert_eq!(req.cmd, Command::Hello {});
    }

    #[test]
    fn scan_defaults() {
        let req: Request = serde_json::from_str(r#"{"id":1,"method":"scan","pid":5}"#).unwrap();
        assert_eq!(
            req.cmd,
            Command::Scan {
                pid: 5,
                writable_only: false,
                max_matches: 1000
            }
        );
    }

    #[test]
    fn server_message_distinguishes_response_and_event() {
        let resp = ServerMessage::Response(Response {
            id: 3,
            result: Some(Reply::Written { len: 4 }),
            error: None,
        });
        let ev = ServerMessage::Event(Event::Exited {
            pid: 9,
            status: ExitStatus::Code(0),
        });
        for msg in [resp, ev] {
            let text = serde_json::to_string(&msg).unwrap();
            assert_eq!(serde_json::from_str::<ServerMessage>(&text).unwrap(), msg);
        }
    }

    #[test]
    fn large_addresses_survive() {
        let msg = ServerMessage::Response(Response {
            id: 1,
            result: Some(Reply::Matches {
                addrs: vec![u64::MAX, 0xffff_ffff_ffff_f000],
                truncated: false,
            }),
            error: None,
        });
        let text = serde_json::to_string(&msg).unwrap();
        assert_eq!(serde_json::from_str::<ServerMessage>(&text).unwrap(), msg);
    }
}
