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
    /// Searches for a signature: bytes of which some bits are left open,
    /// so that code is found again where the addresses inside it have
    /// changed. The frame payload holds the pattern and after it, as long
    /// again, its mask: only the bits set in the mask count. At least one
    /// byte of the mask must be `ff`. Replies like `scan`.
    FindSignature {
        pid: i32,
        /// Only matches that lie wholly from here on,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start: Option<u64>,
        /// and before here: one library, say. Left out, all memory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end: Option<u64>,
        #[serde(default)]
        writable_only: bool,
        #[serde(default = "default_max_matches")]
        max_matches: u32,
    },
    /// Attach to every thread of the process and stop it.
    Attach {
        pid: i32,
    },
    /// Start an Android app afresh and stop it before it has run any code
    /// of its own, attached as after `attach`.
    Launch {
        package: String,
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
    /// Which signals stop the target and are reported, instead of being
    /// handed straight to the program. With `stop`, sets them; either way
    /// replies with the ones now set.
    Signals {
        pid: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop: Option<Vec<i32>>,
    },
    /// Forgets the signal the target last stopped for, so that its thread
    /// is not handed it when it runs again: the program goes on as if the
    /// signal had never been raised.
    DropSignal {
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
    /// Replies with the breakpoints now set. One that is already at `addr`
    /// takes the new rule and counts from nothing again.
    SetBreakpoint {
        pid: i32,
        addr: u64,
        /// What reaching it does. Left out, it stops the target every time.
        #[serde(default, skip_serializing_if = "BreakRule::is_plain")]
        rule: BreakRule,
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
        /// For 32-bit ARM code, which of its two encodings to read the
        /// bytes as. Left out, the daemon goes by the address: an odd one
        /// means Thumb, otherwise what the function's symbol says.
        #[serde(default)]
        mode: Option<CodeMode>,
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
        /// Functions only, or data only; both when left out.
        #[serde(default)]
        only: Option<SymbolType>,
    },
    /// Text found in `len` bytes of memory at `addr`: runs of at least
    /// `min_len` printable characters, as UTF-8 or as UTF-16.
    Strings {
        pid: i32,
        addr: u64,
        len: u64,
        #[serde(default = "default_min_string")]
        min_len: u32,
        /// Keep only strings containing this, ignoring case.
        #[serde(default)]
        query: String,
        #[serde(default = "default_max_matches")]
        max: u32,
    },
    /// Everything that refers to `addr`: code that calls it, jumps to it or
    /// takes its address, and memory that holds it as a pointer.
    FindRefs {
        pid: i32,
        addr: u64,
        #[serde(default = "default_max_refs")]
        max: u32,
    },
    /// The memory this connection has changed with `write_mem`. The reply
    /// payload holds, for each patch in turn, its original bytes and then
    /// the bytes there now.
    Patches {
        pid: i32,
    },
    /// Compares the code of every file mapped executable with the file on
    /// disk: what differs was written there after loading, by a hook, a
    /// patch or an unpacker. Breakpoints of this daemon are not counted.
    /// Replies `changed_code`.
    ChangedCode {
        pid: i32,
        /// Only the files whose path contains this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<String>,
        /// The most changes to list.
        #[serde(default = "default_max_matches")]
        max: u32,
    },
    /// What the file whose path contains `module` takes from other files:
    /// each slot the loader fills with an address, the name it looked
    /// that up by, and what the slot holds now. Replies `imports`.
    Imports {
        pid: i32,
        module: String,
    },
    /// Every function of the file whose path contains `module`, lowest
    /// first: those its symbols name and those only its unwind table
    /// knows, as in a library stripped of its symbols. Replies `functions`.
    Functions {
        pid: i32,
        module: String,
        #[serde(default = "default_max_matches")]
        max: u32,
    },
    /// Finds the tables of `JNINativeMethod` a library hands to
    /// `RegisterNatives`, which say which function carries out which Java
    /// `native` method, by their look in the libraries' data. Replies
    /// `native_methods`.
    NativeMethods {
        pid: i32,
        /// Only the files whose path contains this; left out, the app's
        /// own libraries, not the system's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<String>,
        #[serde(default = "default_max_matches")]
        max: u32,
    },
    /// Writes the original bytes back over the patch containing `addr`, or
    /// over all of them when `addr` is left out. Replies like `patches`.
    RevertPatch {
        pid: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        addr: Option<u64>,
    },
    /// Starts a value search: remembers every place where the value in the
    /// frame payload is stored, aligned to its width, for `scan_refine` to
    /// narrow down. The payload's length is the width: 1, 2, 4 or 8.
    ScanNew {
        pid: i32,
        #[serde(default)]
        kind: ValueKind,
        #[serde(default = "default_true")]
        writable_only: bool,
        /// How many of the places found to list in the reply.
        #[serde(default = "default_max_listed")]
        max: u32,
    },
    /// Keeps, of the places the search still holds, those whose value now
    /// passes `filter`. `equal` compares with the frame payload.
    ScanRefine {
        pid: i32,
        filter: ScanFilter,
        #[serde(default = "default_max_listed")]
        max: u32,
    },
    /// Forgets the value search on `pid`.
    ScanClear {
        pid: i32,
    },
    /// Turns the system call log on or off. While it is on, `syscalls`
    /// events report the calls the target makes; it runs slower for it.
    TraceSyscalls {
        pid: i32,
        enabled: bool,
        /// Report only these calls, by name. Empty reports all.
        #[serde(default)]
        only: Vec<String>,
    },
    /// Turns the function `addr` lies in back into C. Where no symbol says
    /// where that function starts, `addr` is taken for its first
    /// instruction.
    Decompile {
        pid: i32,
        addr: u64,
        /// For 32-bit ARM code, which of its two encodings the function
        /// is in. Left out, the function's symbol says, then an odd
        /// address, then the look of the bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<CodeMode>,
    },
    /// What the daemon can tell about its own workings, for finding out
    /// why something about the debugger went wrong. With `pid`, a process
    /// that is attached to, also the way its latest step-out went.
    Diagnostics {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<i32>,
    },
}

fn default_min_string() -> u32 {
    4
}

fn default_max_refs() -> u32 {
    500
}

fn default_max_listed() -> u32 {
    200
}

fn default_true() -> bool {
    true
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
    /// The process an app was started as, and its threads.
    Launched {
        pid: i32,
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
        /// The same breakpoints in the same order, each with its rule and
        /// how often it has been reached.
        #[serde(default)]
        details: Vec<BreakpointInfo>,
    },
    /// The signals that stop the target, by number.
    Signals {
        stop: Vec<i32>,
    },
    /// The instructions' bytes are in the frame payload.
    Instructions {
        instructions: Vec<Instruction>,
        /// The encoding the bytes were read as, when the code is 32-bit ARM.
        #[serde(default)]
        mode: Option<CodeMode>,
    },
    /// One entry per requested address, `None` where nothing is known.
    Names {
        names: Vec<Option<SymbolRef>>,
        /// One entry per requested address as well: the library or
        /// program it lies in, whether or not a symbol covers it.
        #[serde(default)]
        images: Vec<Option<ImageRef>>,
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
    Strings {
        strings: Vec<FoundString>,
        truncated: bool,
    },
    Refs {
        refs: Vec<Reference>,
        truncated: bool,
    },
    /// The frame payload holds each patch's original bytes followed by
    /// its current bytes, in the order of `patches`.
    Patches {
        patches: Vec<Patch>,
    },
    Imports {
        /// The file the imports are of.
        path: String,
        imports: Vec<ImportSlot>,
    },
    Functions {
        /// The file the functions are of.
        path: String,
        functions: Vec<FunctionInfo>,
        /// How many the file has, of which `functions` holds the first.
        total: u32,
    },
    NativeMethods {
        methods: Vec<NativeMethodInfo>,
        truncated: bool,
    },
    /// The frame payload holds each change's bytes as the file has them
    /// followed by its bytes in memory, in the order of `changes`.
    ChangedCode {
        /// Each executable mapping of a file that was compared.
        compared: Vec<ComparedCode>,
        /// Stretches of code that differ from the file, in mappings where
        /// most of the code is as the file has it.
        changes: Vec<CodeChange>,
        /// Executable memory that is no file that can be read back: code
        /// made at run time, by a JIT, a hook or an unpacker.
        unfiled: Vec<MapRegion>,
        /// Files whose code could not be read from disk.
        unreadable: Vec<String>,
        truncated: bool,
    },
    Diagnostics {
        /// What has passed between the daemon and Android about apps
        /// that do not respond, oldest first, each line with its time.
        patience: Vec<String>,
        /// The addresses of the last instructions the latest step-out of
        /// `pid` went through, oldest first.
        #[serde(default)]
        followed: Vec<u64>,
    },
    /// A function as C, worked out from its machine code: a reading of
    /// what the code does, not the source it was built from.
    Pseudocode {
        /// Where the function starts.
        entry: u64,
        /// Its symbol, when it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<SymbolRef>,
        text: String,
    },
    /// Where a value search stands. The frame payload holds the current
    /// value at each of `addrs`, `width` bytes apiece.
    ScanSet {
        /// How many places the search holds.
        count: u64,
        /// The first of them.
        addrs: Vec<u64>,
        width: u8,
        /// The first search found more places than it keeps.
        truncated: bool,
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
    /// System calls the target finished since the last such event, oldest
    /// first. Sent only while `trace_syscalls` is on.
    Syscalls { pid: i32, calls: Vec<SyscallRecord> },
    /// What breakpoints with a rule noted since the last such event,
    /// oldest first. A client that never gives a breakpoint a rule is
    /// never sent this.
    Hits { pid: i32, hits: Vec<HitRecord> },
}

/// The longest condition or captured expression a rule may hold, in bytes.
pub const MAX_EXPRESSION: usize = 1024;
/// The most expressions one rule may capture.
pub const MAX_CAPTURES: usize = 16;

/// What a breakpoint does when a thread reaches it. Its expressions are
/// written in the small language `docs/PROTOCOL.md` describes: registers
/// by name, `arg0` and on for a function's arguments, memory in square
/// brackets, `str(...)` for a text, and the usual operators.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BreakRule {
    /// Only arrivals for which this holds count; the others are let by
    /// as if the breakpoint were not there. Empty: every arrival counts.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub condition: String,
    /// So many arrivals that count are let by before the first that is
    /// acted on.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skip: u32,
    /// After so many arrivals have been acted on the breakpoint removes
    /// itself. 0: it stays.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub limit: u32,
    /// Do not stop: note the arrival in a `hits` event and let the target
    /// run on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    /// What to work out and note at each arrival that is acted on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capture: Vec<String>,
    /// For a breakpoint that logs, set on a function's first instruction:
    /// note as well what the function returns, when it does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returns: bool,
    /// Registers to change at each arrival that is acted on, each written
    /// `register = value`, as in `arg1 = 0` or `x0 = arg0 + 8`. Every value
    /// is worked out from the registers as they were on arrival. This is a
    /// hook: the function goes on with what it is given here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<String>,
    /// For a breakpoint on a function's first instruction: registers to
    /// change when the call returns, as in `ret = 1`, so that the caller
    /// gets what is given here and not what the function returned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_return: Vec<String>,
    /// For a breakpoint on a function's first instruction: do not run the
    /// function, return from it at once to its caller, with `on_return`
    /// giving what it returns.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub return_at_once: bool,
}

impl BreakRule {
    /// Whether this is the rule of a breakpoint that was given none: stop
    /// every time, note nothing.
    pub fn is_plain(&self) -> bool {
        *self == BreakRule::default()
    }

    /// Whether it changes what the program does: a hook, which a
    /// connection that may only look is not given.
    pub fn changes(&self) -> bool {
        !self.set.is_empty() || !self.on_return.is_empty() || self.return_at_once
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One breakpoint as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointInfo {
    pub addr: u64,
    #[serde(default, skip_serializing_if = "BreakRule::is_plain")]
    pub rule: BreakRule,
    /// How many arrivals have counted so far: all of them, or those its
    /// condition held for.
    #[serde(default)]
    pub hits: u64,
    /// How many arrivals its condition could not be worked out for, as
    /// where it reads memory that is not there. Those do not count.
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub failed: u64,
    /// Why the latest of those could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

fn is_zero64(n: &u64) -> bool {
    *n == 0
}

/// One arrival at a breakpoint with a rule, or the return of a call that
/// such an arrival began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitRecord {
    /// The breakpoint's address.
    pub addr: u64,
    pub tid: i32,
    /// Which of the arrivals that counted this is, the first being 1.
    pub count: u64,
    /// What the rule's `capture` expressions came to, in their order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<Captured>,
    /// Set in the record of a return, which comes after the record of the
    /// call and has its `count`: what the function returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ret: Option<u64>,
    /// The breakpoint has reached its limit with this arrival and is gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last: bool,
}

/// What one captured expression came to.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Captured {
    /// The number, or for a text the address it was read from.
    #[serde(default)]
    pub value: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Why it could not be worked out, when it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One system call, reported when it returns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyscallRecord {
    pub tid: i32,
    pub nr: u64,
    /// The call's name, or `syscall_<nr>` for one this build does not know.
    pub name: String,
    /// As many arguments as the call takes, or all six registers for a
    /// call whose count this build does not know.
    pub args: Vec<u64>,
    /// What it returned; a negative value is an error number. Left out for
    /// calls that do not return, such as `exit_group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ret: Option<i64>,
    /// A path the call was given, where it takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoundString {
    pub addr: u64,
    pub text: String,
    /// Stored as UTF-16, two bytes a character.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wide: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reference {
    /// Where the reference is: the instruction, or the pointer in memory.
    pub addr: u64,
    pub kind: RefKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Call,
    Jump,
    /// A conditional jump.
    Branch,
    /// Code that computes the address or reads what is stored there.
    Address,
    /// Memory holding the address as a 64-bit pointer.
    Pointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub addr: u64,
    pub len: u32,
}

/// One executable mapping of a file, compared with the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparedCode {
    pub path: String,
    pub start: u64,
    /// How many bytes were compared, and how many of them differ. Where
    /// most differ, the file on disk is not what runs: it was packed or
    /// encrypted and unpacked in memory, or replaced since it was loaded.
    pub compared: u64,
    pub differing: u64,
}

/// One entry of a table of native methods.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeMethodInfo {
    /// Where the entry is.
    pub entry: u64,
    /// The Java method's name and signature, as `(Ljava/lang/String;)V`.
    pub name: String,
    pub signature: String,
    /// The function that carries it out, and its symbol if it has one.
    pub function: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolRef>,
    /// The file the table is in.
    pub path: String,
}

/// One function of a file, where it is in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub addr: u64,
    /// How many bytes long it is; 0 where nothing says.
    pub len: u64,
    /// Its name, demangled, where a symbol gives it one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One slot of a file's imports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportSlot {
    /// Where the slot is.
    pub slot: u64,
    /// The name the loader looked the address up by.
    pub name: String,
    /// What the slot holds now.
    pub value: u64,
    /// The symbol that address lies in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SymbolRef>,
    /// The path of the memory that address lies in; empty for none.
    #[serde(default)]
    pub target_path: String,
    /// Whether the file that address lies in defines `name`: then the
    /// slot leads where the loader put it, whatever the symbol there is
    /// called.
    #[serde(default)]
    pub defined_there: bool,
}

/// A stretch of code that differs from its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeChange {
    pub addr: u64,
    pub len: u32,
    pub path: String,
    /// Where in the file the stretch is.
    pub file_offset: u64,
    /// Written by `write_mem` through this daemon.
    pub ours: bool,
}

/// How the values of a search are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// A signed integer of the search's width.
    #[default]
    Int,
    /// A 4-byte or 8-byte floating point number.
    Float,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanFilter {
    /// Equal to the value in the frame payload.
    Equal,
    /// Different from what it was at the previous search.
    Changed,
    Unchanged,
    Increased,
    Decreased,
    /// Keep everything; only brings the values up to date.
    Any,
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
    /// Whether the system has frozen it, as Android does to an app in the
    /// background: it then runs no code at all until it is thawed.
    #[serde(default)]
    pub frozen: bool,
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
    /// For `Watchpoint` stops, the address of the watchpoint. For a signal
    /// the kernel raised over what the thread did, the address it was
    /// raised for: the memory that could not be accessed, or the
    /// instruction that could not be carried out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<u64>,
    /// For `Signal` stops, the process that sent the signal. Left out for
    /// one the kernel raised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<i32>,
    /// Signals the thread was given while it was being stepped. Each one
    /// the program handles has taken the thread into its handler, which
    /// is then where the step ended.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<DeliveredSignal>,
}

/// A signal that reached a thread in the middle of a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredSignal {
    pub signal: i32,
    /// The process that sent it, or 0 when it came from the kernel.
    pub sender: i32,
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
    /// Found by searching the stack for a return address, where nothing
    /// said how to get to the caller: such a frame may be a leftover of an
    /// earlier call.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guessed: bool,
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
    /// What the memory at `target` holds, when that says more than the
    /// address does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refers: Option<Refers>,
}

/// What an instruction's operand leads to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Refers {
    /// The text stored at the address the instruction takes.
    String {
        text: String,
        /// Stored as UTF-16.
        #[serde(default)]
        wide: bool,
        /// The text goes on past what is given here.
        #[serde(default)]
        cut: bool,
    },
    /// The pointer the instruction loads, or calls or jumps through.
    Pointer {
        addr: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<SymbolRef>,
    },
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

/// An address expressed as a library or program plus the address the
/// file itself gives the place, which is what a disassembler opened on
/// the file shows, and stays the same from one run to the next.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageRef {
    /// File name of the module, without its directory. For a library
    /// loaded from inside another file, an APK, that file's name, `@` and
    /// the offset in it the library starts at: `base.apk@0x4000`.
    pub module: String,
    pub addr: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub module: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
    #[serde(default)]
    pub kind: SymbolType,
}

/// What a symbol names: code, or a variable, table or constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolType {
    #[default]
    Function,
    Data,
}

/// The two encodings of 32-bit ARM code: four bytes an instruction, or
/// two and four.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeMode {
    Arm,
    Thumb,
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
