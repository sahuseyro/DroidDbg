//! The ptrace debug engine.
//!
//! Linux ties a tracee to the *thread* that attached to it: every later
//! ptrace request and `waitpid` must come from that same thread. Each
//! [`Session`] therefore owns one engine thread; the public methods send it
//! commands over a channel and wait for the answer.
//!
//! The engine runs in all-stop mode: when one thread stops for a reason the
//! user should see, every other thread is stopped before the event is
//! reported, and `cont` resumes them all.
//!
//! Breakpoints are trap instructions written over the code, and they are in
//! memory only while the target runs. Whenever it is stopped the original
//! bytes are back, so memory reads show real code and a single-step never
//! has to step around a trap.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use droiddbg_proto::{
    signal, BreakRule, BreakpointInfo, Captured, DeliveredSignal, Event, ExitStatus, HitRecord,
    InstructionKind, Registers, StopInfo, StopReason, SyscallRecord, ThreadInfo, Watchpoint,
    MAX_CAPTURES, MAX_EXPRESSION,
};
use libc::{c_int, c_long, pid_t};

use crate::arm32;
use crate::disasm::{self, Arch, Decoded};
use crate::expr::{Assignment, Expr, Scene, Value};
use crate::mem::ProcMem;
pub use crate::spawn::Told;
use crate::{procfs, regs, spawn, syscalls, unwind, watch, Error, Result};

// Kernel ABI constants, defined here because the libc crate does not export
// all of them for every target we build for.
pub(crate) const PTRACE_CONT: c_int = 7;
const PTRACE_SINGLESTEP: c_int = 9;
pub(crate) const PTRACE_DETACH: c_int = 17;
pub(crate) const PTRACE_SYSCALL: c_int = 24;
pub(crate) const PTRACE_GETEVENTMSG: c_int = 0x4201;
const PTRACE_GETSIGINFO: c_int = 0x4202;
const PTRACE_GETREGSET: c_int = 0x4204;
const PTRACE_SETREGSET: c_int = 0x4205;
pub(crate) const PTRACE_SEIZE: c_int = 0x4206;
pub(crate) const PTRACE_INTERRUPT: c_int = 0x4207;
pub(crate) const PTRACE_O_TRACESYSGOOD: usize = 1;
pub(crate) const PTRACE_O_TRACECLONE: usize = 1 << 3;
/// The stop signal of a system call stop, which the option above tells
/// apart from a real SIGTRAP.
const SYSCALL_STOP: c_int = libc::SIGTRAP | 0x80;
const PTRACE_EVENT_CLONE: c_int = 3;
pub(crate) const PTRACE_EVENT_STOP: c_int = 128;
const NT_PRSTATUS: usize = 1;
pub(crate) const WALL: c_int = 0x4000_0000;
/// Only wait for tracees of the calling thread, so sessions never steal
/// each other's events.
pub(crate) const WNOTHREAD: c_int = 0x2000_0000;

/// How often a running target is polled for events.
const POLL_RUNNING: Duration = Duration::from_millis(10);
/// How often a fully stopped target is checked for having been killed.
const POLL_STOPPED: Duration = Duration::from_millis(250);
/// A single-step that has not finished by then is sitting in a blocking
/// system call and gets interrupted.
const STEP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a step-out single-steps before it looks for new commands.
const TRACE_SLICE: Duration = Duration::from_millis(5);
/// A single-step is normally over within microseconds, so its result is
/// polled this many times before the engine starts sleeping between polls.
const STEP_SPINS: u32 = 2000;
/// While system calls are logged every call waits for the engine, so the
/// target is polled this often, and less often once it has gone quiet.
const POLL_SYSCALLS: Duration = Duration::from_micros(100);
const POLL_SYSCALLS_QUIET: Duration = Duration::from_millis(2);
/// Polls that found nothing before the engine sleeps between polls, and
/// before the target counts as quiet.
const QUIET_SPINS: u32 = 50;
const QUIET_AFTER: u32 = 250;
/// Logged calls are sent on in batches: when this many have gathered, or
/// when the oldest has waited this long.
const CALL_BATCH: usize = 256;
const CALL_DELAY: Duration = Duration::from_millis(30);
/// The longest path read out of a call's arguments.
const PATH_BYTES: usize = 256;

/// The signal bionic keeps for asking a process to have its threads'
/// stacks written out: the fourth of the real-time ones.
const DUMP_REQUEST: c_int = 35;

/// How a signal a process sent with `kill` or `sigqueue` is marked, as
/// against one the kernel raised for something the thread did.
const SI_USER: c_int = 0;
const SI_QUEUE: c_int = -1;
const SI_TKILL: c_int = -6;
/// And one the kernel raised with nothing to say about where.
const SI_KERNEL: c_int = 0x80;

/// The signals the kernel raises over an address: the memory a thread
/// could not access, or the instruction it could not carry out.
const RAISED_OVER_AN_ADDRESS: &[c_int] = &[
    libc::SIGILL,
    libc::SIGBUS,
    libc::SIGFPE,
    libc::SIGSEGV,
    libc::SIGSYS,
];

/// What the kernel tells about the signal a thread has just stopped for.
struct Raised {
    /// How it came about: one of the marks above, or for a signal the
    /// kernel raised a positive number saying over what.
    code: c_int,
    /// The sender's pid, for one that was sent.
    pid: i32,
    /// The address, for one that was raised over one.
    addr: u64,
}

fn raised(tid: pid_t) -> Option<Raised> {
    // What the kernel fills in: three numbers, then on a 64-bit system a
    // gap, then for a signal that was sent the sender's pid, and for one
    // raised over an address that address.
    #[repr(C, align(8))]
    struct Info([i32; 32]);
    let mut info = Info([0; 32]);
    ptrace(PTRACE_GETSIGINFO, tid, 0, &mut info as *mut Info as usize).ok()?;
    let at = if cfg!(target_pointer_width = "64") {
        4
    } else {
        3
    };
    Some(Raised {
        code: info.0[2],
        pid: info.0[at],
        addr: info.0[at] as u32 as u64 | (info.0[at + 1] as u32 as u64) << 32,
    })
}

/// The process that sent the signal `tid` has just stopped for, when it
/// was sent by one.
fn sender(tid: pid_t) -> Option<i32> {
    let raised = raised(tid)?;
    matches!(raised.code, SI_USER | SI_QUEUE | SI_TKILL).then_some(raised.pid)
}

/// The address the kernel raised `signal` over, which `tid` has just
/// stopped for, when it raised it over one.
fn fault_address(tid: pid_t, signal: c_int) -> Option<u64> {
    if !RAISED_OVER_AN_ADDRESS.contains(&signal) {
        return None;
    }
    let raised = raised(tid)?;
    (raised.code > 0 && raised.code != SI_KERNEL).then_some(raised.addr)
}

/// The most calls whose return is waited for at a time. A function that
/// never comes back the way it was called would otherwise pile them up.
const MAX_AWAITED: usize = 4096;

pub type EventSink = Box<dyn Fn(Event) + Send>;

pub(crate) fn ptrace(request: c_int, tid: pid_t, addr: usize, data: usize) -> io::Result<c_long> {
    // SAFETY: the pointer-carrying requests used in this module pass
    // addresses of live locals; all others pass plain integers.
    let ret = unsafe { libc::ptrace(request as _, tid, addr, data) };
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn is_esrch(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::ESRCH)
}

type Reply<T> = Sender<Result<T>>;

enum Cmd {
    Threads(Reply<Vec<ThreadInfo>>),
    Regs(i32, Reply<Registers>),
    SetReg(i32, String, u64, Reply<Registers>),
    SetWatchpoint(Watchpoint, Reply<Vec<Watchpoint>>),
    RemoveWatchpoint(u64, Reply<Vec<Watchpoint>>),
    Watchpoints(Reply<Vec<Watchpoint>>),
    Interrupt(Reply<()>),
    Continue(Reply<()>),
    Step(i32, Reply<StopInfo>),
    StepOver(i32, Reply<Option<StopInfo>>),
    StepOut(i32, bool, Reply<()>),
    Followed(Reply<Vec<u64>>),
    RunTo(u64, Reply<()>),
    SetBreakpoint(u64, BreakRule, Reply<Vec<BreakpointInfo>>),
    RemoveBreakpoint(u64, Reply<Vec<BreakpointInfo>>),
    Breakpoints(Reply<Vec<BreakpointInfo>>),
    Patches(Reply<Vec<(u64, Vec<u8>)>>),
    TraceSyscalls(bool, Vec<String>, Reply<()>),
    Signals(Option<Vec<i32>>, Reply<Vec<i32>>),
    DropSignal(Reply<()>),
    Detach(Reply<()>),
}

fn addresses(breakpoints: Vec<BreakpointInfo>) -> Vec<u64> {
    breakpoints.iter().map(|b| b.addr).collect()
}

/// A debug session on one process. Dropping it detaches.
pub struct Session {
    pid: i32,
    tx: Sender<Cmd>,
    thread: Option<JoinHandle<()>>,
}

impl Session {
    /// Attaches to every thread of `pid` and stops the process. Stops that
    /// happen later on their own are delivered through `sink`.
    pub fn attach(pid: i32, sink: EventSink) -> Result<Session> {
        Session::open(sink, move |engine| {
            engine.pid = pid;
            engine.attach_all()
        })
    }

    /// Catches a process as `parent` starts it, before it has run any code
    /// of its own, and leaves it stopped: this is how an Android app is
    /// debugged from its first instruction, `parent` being the process all
    /// apps are started from. `start` is run once `parent` is watched and
    /// should bring the start about. Every process `parent` then starts is
    /// followed until `tell` knows it for the one that is wanted or for
    /// another, which is let go; `parent` itself runs on as before. Fails
    /// if the wanted one has not shown up after `wait`.
    pub fn catch(
        parent: i32,
        wait: Duration,
        start: Box<dyn FnOnce() + Send>,
        tell: Box<dyn Fn(i32) -> Told + Send>,
        sink: EventSink,
    ) -> Result<Session> {
        Session::open(sink, move |engine| {
            engine.pid = spawn::catch(parent, wait, start, &*tell)?;
            engine.narrow = cfg!(target_arch = "aarch64") && procfs::is_32bit(engine.pid);
            // It is left where it was recognised, in a stop.
            engine.threads.insert(engine.pid, Tracee::new(true));
            Ok(())
        })
    }

    /// Starts the thread a session's tracing is done on. `begin` attaches
    /// it to its process, whose number it leaves in the engine.
    fn open(
        sink: EventSink,
        begin: impl FnOnce(&mut Engine) -> Result<()> + Send + 'static,
    ) -> Result<Session> {
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("dbg".into())
            .spawn(move || {
                let mut engine = Engine {
                    pid: 0,
                    threads: BTreeMap::new(),
                    breakpoints: BTreeMap::new(),
                    watchpoints: Vec::new(),
                    watch_version: 0,
                    trace: None,
                    syscalls: None,
                    calls: Vec::new(),
                    calls_since: Instant::now(),
                    awaited: Vec::new(),
                    hits: Vec::new(),
                    hits_since: Instant::now(),
                    stops_on: signal::STOPPED_ON.to_vec(),
                    reported: None,
                    quiet: 0,
                    mem: None,
                    narrow: false,
                    delivered: Vec::new(),
                    followed: VecDeque::new(),
                    sink,
                };
                let begun = begin(&mut engine).map(|()| engine.pid);
                let ok = begun.is_ok();
                let _ = ready_tx.send(begun);
                if ok {
                    engine.run(rx);
                }
            })
            .map_err(|e| Error::Os {
                op: "spawn debug thread",
                source: e,
            })?;
        match ready_rx.recv() {
            Ok(Ok(pid)) => Ok(Session {
                pid,
                tx,
                thread: Some(thread),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::Exited),
        }
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    fn call<T>(&self, make: impl FnOnce(Reply<T>) -> Cmd) -> Result<T> {
        let (tx, rx) = mpsc::channel();
        self.tx.send(make(tx)).map_err(|_| Error::Exited)?;
        rx.recv().map_err(|_| Error::Exited)?
    }

    pub fn threads(&self) -> Result<Vec<ThreadInfo>> {
        self.call(Cmd::Threads)
    }

    /// Registers of a stopped thread.
    pub fn regs(&self, tid: i32) -> Result<Registers> {
        self.call(|r| Cmd::Regs(tid, r))
    }

    /// Sets one register of a stopped thread, by the name [`regs`](Self::regs)
    /// gives it, and returns the registers as they are afterwards.
    pub fn set_reg(&self, tid: i32, name: &str, value: u64) -> Result<Registers> {
        self.call(|r| Cmd::SetReg(tid, name.to_string(), value, r))
    }

    /// Stops the target when the watched bytes are accessed, in any thread.
    /// Replaces a watchpoint already at that address. Returns all that are set.
    pub fn set_watchpoint(&self, watchpoint: Watchpoint) -> Result<Vec<Watchpoint>> {
        self.call(|r| Cmd::SetWatchpoint(watchpoint, r))
    }

    pub fn remove_watchpoint(&self, addr: u64) -> Result<Vec<Watchpoint>> {
        self.call(|r| Cmd::RemoveWatchpoint(addr, r))
    }

    pub fn watchpoints(&self) -> Result<Vec<Watchpoint>> {
        self.call(Cmd::Watchpoints)
    }

    /// Stops all threads; returns once they are stopped.
    pub fn interrupt(&self) -> Result<()> {
        self.call(Cmd::Interrupt)
    }

    /// Resumes all stopped threads.
    pub fn cont(&self) -> Result<()> {
        self.call(Cmd::Continue)
    }

    /// Executes one instruction on `tid`; the other threads stay stopped.
    pub fn step(&self, tid: i32) -> Result<StopInfo> {
        self.call(|r| Cmd::Step(tid, r))
    }

    /// Like [`step`](Self::step), but a call instruction runs until the
    /// function returns. A step that is already over returns its stop; one
    /// that is still inside the call returns `None` and reports through
    /// the event sink.
    pub fn step_over(&self, tid: i32) -> Result<Option<StopInfo>> {
        self.call(|r| Cmd::StepOver(tid, r))
    }

    /// Runs `tid` until the function it is in has returned, then reports a
    /// stop through the event sink. Calls on the way are stepped over.
    ///
    /// `at_entry` says the thread stands on the function's first
    /// instruction, where the return address is still where a call leaves
    /// it; the step-out then also ends on the thread being back there.
    pub fn step_out(&self, tid: i32, at_entry: bool) -> Result<()> {
        self.call(|r| Cmd::StepOut(tid, at_entry, r))
    }

    /// The addresses of the last instructions the latest step-out went
    /// through, oldest first.
    pub fn followed(&self) -> Result<Vec<u64>> {
        self.call(Cmd::Followed)
    }

    /// Resumes all threads until one of them reaches `addr`.
    pub fn run_to(&self, addr: u64) -> Result<()> {
        self.call(|r| Cmd::RunTo(addr, r))
    }

    /// Sets a breakpoint and returns all that are set. Works on a running
    /// target as well.
    pub fn set_breakpoint(&self, addr: u64) -> Result<Vec<u64>> {
        self.set_rule(addr, BreakRule::default()).map(addresses)
    }

    /// Sets a breakpoint that does what `rule` says when it is reached,
    /// in place of any that is at `addr` already, and returns all that
    /// are set. What it notes arrives through the event sink.
    pub fn set_rule(&self, addr: u64, rule: BreakRule) -> Result<Vec<BreakpointInfo>> {
        self.call(|r| Cmd::SetBreakpoint(addr, rule, r))
    }

    pub fn remove_breakpoint(&self, addr: u64) -> Result<Vec<u64>> {
        self.call(|r| Cmd::RemoveBreakpoint(addr, r)).map(addresses)
    }

    pub fn breakpoints(&self) -> Result<Vec<u64>> {
        self.breakpoint_details().map(addresses)
    }

    /// The breakpoints that are set, each with its rule and how often it
    /// has been reached.
    pub fn breakpoint_details(&self) -> Result<Vec<BreakpointInfo>> {
        self.call(Cmd::Breakpoints)
    }

    /// The signals that stop the target and are reported, after setting
    /// them to `stop` if that is given. Any other signal is handed
    /// straight to the program.
    pub fn signals(&self, stop: Option<Vec<i32>>) -> Result<Vec<i32>> {
        self.call(|r| Cmd::Signals(stop, r))
    }

    /// Forgets the signal the target last stopped for, so that its thread
    /// goes on without it.
    pub fn drop_signal(&self) -> Result<()> {
        self.call(Cmd::DropSignal)
    }

    /// The code bytes that trap instructions are standing in for right
    /// now, by address. Empty whenever the target is stopped.
    pub fn patches(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        self.call(Cmd::Patches)
    }

    /// Turns the system call log on or off. While it is on, the calls the
    /// target makes arrive through the event sink, those named in `only`
    /// or, if that is empty, all of them.
    pub fn trace_syscalls(&self, enabled: bool, only: Vec<String>) -> Result<()> {
        self.call(|r| Cmd::TraceSyscalls(enabled, only, r))
    }

    /// Detaches and lets the process run on.
    pub fn detach(mut self) -> Result<()> {
        let result = self.call(Cmd::Detach);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            let (tx, _rx) = mpsc::channel();
            let _ = self.tx.send(Cmd::Detach(tx));
            let _ = t.join();
        }
    }
}

struct Tracee {
    stopped: bool,
    /// Signal that interrupted the thread and is delivered at next resume.
    pending_signal: c_int,
    /// Which state of the watchpoint list its debug registers hold. A new
    /// thread starts with none set, which is state zero.
    watch_version: u32,
    /// The watchpoint its last trap came from, until that is reported.
    watch_hit: Option<u64>,
    /// Set while the thread is inside a system call that is being logged:
    /// the record its return completes, or `None` for a call that is not
    /// reported, or was reported when made.
    syscall: Option<Option<SyscallRecord>>,
    /// Stands on a breakpoint it ran into while the threads were being
    /// stopped for something else, so that nothing has been made of it
    /// yet. It is let run into the same breakpoint again.
    unheard: bool,
}

impl Tracee {
    fn new(stopped: bool) -> Self {
        Tracee {
            stopped,
            pending_signal: 0,
            watch_version: 0,
            watch_hit: None,
            syscall: None,
            unheard: false,
        }
    }
}

/// How long a thread that was stopped on a breakpoint's trap is given to
/// report it.
const TRAP_WAIT: Duration = Duration::from_millis(200);

/// What a wait status meant for the thread it belongs to.
enum Outcome {
    /// The thread is gone.
    Gone(ExitStatus),
    /// Stopped after creating a new thread, which is now traced too.
    Cloned,
    Stop {
        reason: StopReason,
        signal: c_int,
    },
}

/// What came of letting a thread past a breakpoint that is not for it.
enum Passing {
    /// The breakpoint is not one to be let past.
    No,
    Done,
    /// It was let past, and the thread the breakpoint is for was found to
    /// have arrived at it.
    Arrived(i32),
}

#[derive(PartialEq)]
enum Flow {
    Run,
    Finished,
}

struct Breakpoint {
    /// Set by the user; stays until removed.
    user: bool,
    /// Set by a step or a run-to; gone at the next reported stop.
    temporary: Option<Condition>,
    /// The code the trap replaced, while the trap is in memory.
    saved: Option<Vec<u8>>,
    /// In a 32-bit ARM target, whether the code there is Thumb.
    thumb: bool,
    /// What the user's breakpoint does when it is reached, if that is
    /// anything but stopping the target every time.
    rule: Option<Arc<Rule>>,
    /// How many arrivals have counted, how many could not be judged
    /// because the condition could not be worked out, and why the latest
    /// of those could not.
    hits: u64,
    failed: u64,
    failure: Option<String>,
}

impl Breakpoint {
    /// One that nothing stands on yet.
    fn bare(thumb: bool) -> Self {
        Breakpoint {
            user: false,
            temporary: None,
            saved: None,
            thumb,
            rule: None,
            hits: 0,
            failed: 0,
            failure: None,
        }
    }
}

/// A breakpoint's rule as the user gave it, and its expressions as read.
struct Rule {
    given: BreakRule,
    condition: Option<Expr>,
    capture: Vec<Expr>,
    /// What a hook changes on arrival, and where the call returns.
    set: Vec<Assignment>,
    on_return: Vec<Assignment>,
}

/// A call that a breakpoint noted being made, or that a hook changes
/// the return of, until the function returns and that is seen to.
struct Awaited {
    tid: i32,
    /// Where the function returns to.
    at: u64,
    /// The stack pointer the function was entered with. It is back
    /// there, or above, once the function has returned; a call of the
    /// same function further down the stack returns with it below.
    min_sp: u64,
    /// The breakpoint, and which of its arrivals this was.
    from: u64,
    count: u64,
    /// The rule of the breakpoint as it was then: whether the return is
    /// noted, and what it changes there.
    rule: Arc<Rule>,
}

/// The words of the registers `assignments` write, and what goes in
/// each, all worked out against `scene`; or why one cannot be.
fn work_out(
    assignments: &[Assignment],
    scene: &Scene,
) -> std::result::Result<Vec<(usize, u64)>, String> {
    assignments.iter().map(|a| a.work_out(scene)).collect()
}

/// What a captured expression came to, as it is noted.
fn captured(result: std::result::Result<Value, String>) -> Captured {
    match result {
        Ok(Value::Number(value)) => Captured {
            value,
            ..Captured::default()
        },
        Ok(Value::Text { addr, text }) => Captured {
            value: addr,
            text: Some(text),
            error: None,
        },
        Err(why) => Captured {
            error: Some(why),
            ..Captured::default()
        },
    }
}

/// Which arrivals at a temporary breakpoint end the step.
#[derive(Clone, Copy)]
struct Condition {
    tid: Option<i32>,
    /// The stack pointer must be back at or above this. A recursive call
    /// reaches the same address with a deeper stack and is let through.
    min_sp: u64,
}

/// What reaching a breakpoint means.
enum Hit {
    /// The user's breakpoint, and its rule says to stop.
    User,
    /// The end of a step-over or run-to.
    StepDone,
    /// Not for this thread or this stack depth, or only to be noted:
    /// carry on.
    Pass,
}

/// A step-out in progress: the thread is single-stepped, and calls are
/// run to their return, until a return instruction has executed.
struct Trace {
    tid: i32,
    /// Running to the return of a call; `pump` reports when it is back.
    in_call: bool,
    /// The stack pointer when the step-out was asked for. The function
    /// keeps what is its own below this.
    floor: u64,
    /// Instructions stepped so far.
    steps: u32,
    /// Where the function returns to, known when the step-out was asked
    /// for at its first instruction: being there again with the stack as
    /// it was is the return, whatever it was made with.
    home: Option<u64>,
}

/// How many events of the target are taken in before a look at what the
/// client asks.
const PUMP_EVENTS: u32 = 64;

/// How many of the latest instructions of a step-out are kept, to show
/// which way one went that ended where it should not have.
const FOLLOWED: usize = 48;

/// The most instructions a step-out follows before it gives up. All the
/// while the target stands still but for the one thread, so a function
/// that never returns, such as a thread's main loop, has to end somewhere.
const TRACE_STEPS: u32 = 200_000;

struct Engine {
    pid: i32,
    threads: BTreeMap<i32, Tracee>,
    breakpoints: BTreeMap<u64, Breakpoint>,
    watchpoints: Vec<Watchpoint>,
    /// Counts changes to `watchpoints`, so each thread's debug registers
    /// can be told to be current or not.
    watch_version: u32,
    trace: Option<Trace>,
    /// Set while system calls are logged: the names to report, all if empty.
    syscalls: Option<Vec<String>>,
    /// Logged calls not sent on yet, and when the first of them was made.
    calls: Vec<SyscallRecord>,
    calls_since: Instant,
    /// Calls that breakpoints noted and that have not returned yet.
    awaited: Vec<Awaited>,
    /// What breakpoints noted and has not been sent on yet, and when the
    /// first of it was.
    hits: Vec<HitRecord>,
    hits_since: Instant,
    /// The signals that stop the target and are reported.
    stops_on: Vec<c_int>,
    /// The thread whose stop for a signal was reported last and the
    /// signal, for as long as the thread has not been handed it.
    reported: Option<(i32, c_int)>,
    /// Polls in a row that found no event.
    quiet: u32,
    /// The target's memory, kept open for reading paths while logging.
    mem: Option<ProcMem>,
    /// Whether the target is a 32-bit ARM process, which a 64-bit Android
    /// runs for apps built only for older phones. Its registers are half
    /// as wide and its code is ARM or Thumb; an address given for a
    /// breakpoint then says which by its lowest bit, as a pointer to a
    /// function does.
    narrow: bool,
    /// Signals given to a thread while it was stepped, until the stop
    /// that ends the step reports them.
    delivered: Vec<DeliveredSignal>,
    /// Where the latest step-out went, instruction by instruction.
    followed: VecDeque<u64>,
    sink: EventSink,
}

/// A code address as given, split into where the code is and, for a 32-bit
/// ARM target, whether it is Thumb code.
fn code_at(narrow: bool, addr: u64) -> (u64, bool) {
    if narrow {
        (addr & !1, addr & 1 == 1)
    } else {
        (addr, false)
    }
}

fn mode(thumb: bool) -> arm32::Mode {
    if thumb {
        arm32::Mode::Thumb
    } else {
        arm32::Mode::Arm
    }
}

impl Engine {
    /// The instruction that stands in for the one at `addr` while a
    /// breakpoint is there; `code` is what is at `addr` now.
    fn trap(&self, thumb: bool, code: &[u8]) -> &'static [u8] {
        if self.narrow {
            arm32::trap(mode(thumb), code)
        } else {
            Arch::NATIVE.trap()
        }
    }

    /// Whether the thread whose registers are `raw` runs Thumb code.
    fn in_thumb(&self, raw: &[u64; regs::WORDS]) -> bool {
        self.narrow && raw[regs::narrow::CPSR] & regs::narrow::THUMB != 0
    }

    fn attach_all(&mut self) -> Result<()> {
        self.narrow = cfg!(target_arch = "aarch64") && procfs::is_32bit(self.pid);
        // Threads can be created while we attach; rescan until a pass finds
        // nothing new.
        loop {
            let mut added = false;
            for tid in procfs::thread_ids(self.pid)? {
                if self.threads.contains_key(&tid) {
                    continue;
                }
                let options = PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD;
                match ptrace(PTRACE_SEIZE, tid, 0, options) {
                    Ok(_) => {
                        self.threads.insert(tid, Tracee::new(false));
                        added = true;
                    }
                    Err(e) if is_esrch(&e) => {}
                    Err(e) => {
                        self.detach_all();
                        return Err(Error::from_io("ptrace attach", tid, e));
                    }
                }
            }
            if !added {
                break;
            }
            self.stop_all()?;
        }
        if self.threads.is_empty() {
            return Err(Error::NoSuchProcess(self.pid));
        }
        Ok(())
    }

    fn run(&mut self, rx: Receiver<Cmd>) {
        loop {
            let running = self.threads.values().any(|t| !t.stopped);
            let tracing = matches!(self.trace, Some(Trace { in_call: false, .. }));
            let timeout = match (tracing, running) {
                (true, _) => Duration::ZERO,
                // Events were coming just now: look for more at once.
                (false, true) if self.quiet == 0 => Duration::ZERO,
                (false, true) if !self.held_up() => POLL_RUNNING,
                (false, true) if self.quiet < QUIET_SPINS => Duration::ZERO,
                (false, true) if self.quiet < QUIET_AFTER => POLL_SYSCALLS,
                (false, true) => POLL_SYSCALLS_QUIET,
                (false, false) => POLL_STOPPED,
            };
            // What is waiting to be sent on is not kept for longer.
            let unsent = !self.calls.is_empty() || !self.hits.is_empty();
            let timeout = if unsent {
                timeout.min(CALL_DELAY)
            } else {
                timeout
            };
            match rx.recv_timeout(timeout) {
                Ok(cmd) => {
                    if self.handle(cmd) == Flow::Finished {
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.detach_all();
                    return;
                }
            }
            if self.pump() == Flow::Finished || self.advance_trace() == Flow::Finished {
                return;
            }
            if self.calls.len() >= CALL_BATCH
                || (!self.calls.is_empty() && self.calls_since.elapsed() >= CALL_DELAY)
            {
                self.flush_calls();
            }
            if self.hits.len() >= CALL_BATCH
                || (!self.hits.is_empty() && self.hits_since.elapsed() >= CALL_DELAY)
            {
                self.flush_hits();
            }
        }
    }

    /// Whether the target is made to wait for this engine again and
    /// again while it runs: at every system call that is logged, at
    /// every arrival at a breakpoint that is let by or only noted, and
    /// where a noted call returns. The sooner each is seen to, the less
    /// the program is slowed.
    fn held_up(&self) -> bool {
        self.syscalls.is_some()
            || !self.awaited.is_empty()
            || self
                .breakpoints
                .values()
                .any(|b| b.user && b.rule.is_some())
    }

    fn flush_calls(&mut self) {
        if !self.calls.is_empty() {
            (self.sink)(Event::Syscalls {
                pid: self.pid,
                calls: std::mem::take(&mut self.calls),
            });
        }
    }

    fn flush_hits(&mut self) {
        if !self.hits.is_empty() {
            (self.sink)(Event::Hits {
                pid: self.pid,
                hits: std::mem::take(&mut self.hits),
            });
        }
    }

    /// Sends an event on, after what was logged and noted before it
    /// happened.
    fn emit(&mut self, event: Event) {
        self.flush_calls();
        self.flush_hits();
        (self.sink)(event);
    }

    fn note_hit(&mut self, hit: HitRecord) {
        if self.hits.is_empty() {
            self.hits_since = Instant::now();
        }
        self.hits.push(hit);
    }

    fn log_call(&mut self, call: SyscallRecord) {
        if self.calls.is_empty() {
            self.calls_since = Instant::now();
        }
        self.calls.push(call);
    }

    /// Takes in a system call stop of `tid`: going into a call notes what
    /// it is, coming out of it completes the note and logs it.
    fn note_syscall(&mut self, tid: i32) {
        if self.syscalls.is_none() {
            return;
        }
        let Ok(raw) = self.raw_regs(tid) else { return };
        let narrow = self.narrow;
        let frame = match narrow {
            true => syscalls::narrow::frame(&raw),
            false => syscalls::frame(&raw),
        };
        let pending = self.threads.get_mut(&tid).and_then(|t| t.syscall.take());
        if let Some(pending) = pending {
            if let Some(mut call) = pending {
                call.ret = Some(frame.ret);
                self.log_call(call);
            }
            return;
        }
        // Logging can begin while a thread is inside a call; its way out
        // is not a call being made.
        if frame.entering == Some(false) {
            return;
        }
        let (name, arity) = match narrow {
            true => {
                let name = syscalls::narrow::name(frame.nr);
                let arity = syscalls::narrow::arity(&name);
                (name, arity)
            }
            false => {
                let name = syscalls::name(frame.nr);
                let arity = syscalls::arity(&name);
                (name, arity)
            }
        };
        let wanted = self
            .syscalls
            .as_ref()
            .is_some_and(|only| only.is_empty() || only.contains(&name));
        let call = wanted.then(|| SyscallRecord {
            tid,
            nr: frame.nr,
            path: syscalls::path_argument(&name).and_then(|i| self.read_path(frame.args[i])),
            name: name.clone(),
            args: frame.args[..arity.unwrap_or(frame.args.len())].to_vec(),
            ret: None,
        });
        let inside = if syscalls::never_returns(&name) {
            if let Some(call) = call {
                self.log_call(call);
            }
            None
        } else {
            call
        };
        if let Some(tracee) = self.threads.get_mut(&tid) {
            tracee.syscall = Some(inside);
        }
    }

    /// The zero-terminated text at `addr` in the target, if it can be read.
    fn read_path(&mut self, addr: u64) -> Option<String> {
        if self.mem.is_none() {
            self.mem = ProcMem::open(self.pid, false).ok();
        }
        let mut buf = [0u8; PATH_BYTES];
        let got = self.mem.as_ref()?.read(addr, &mut buf).ok()?;
        let text = &buf[..got];
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        (end > 0).then(|| String::from_utf8_lossy(&text[..end]).into_owned())
    }

    fn trace_syscalls(&mut self, enabled: bool, only: Vec<String>) -> Result<()> {
        let narrow = self.narrow;
        let known = |name: &String| match narrow {
            true => syscalls::narrow::number(name).is_some(),
            false => syscalls::number(name).is_some(),
        };
        if let Some(unknown) = only.iter().find(|name| !known(name)) {
            return Err(Error::BadRequest(format!(
                "no system call is named {unknown}"
            )));
        }
        // Threads leave their stop the new way, so they are stopped for it.
        self.with_target_paused(|engine| {
            engine.syscalls = enabled.then_some(only);
            if !enabled {
                engine.mem = None;
                for tracee in engine.threads.values_mut() {
                    tracee.syscall = None;
                }
            }
        })?;
        self.flush_calls();
        Ok(())
    }

    /// `Finished` once a command has seen the last thread go.
    fn flow(&self) -> Flow {
        if self.threads.is_empty() {
            Flow::Finished
        } else {
            Flow::Run
        }
    }

    fn handle(&mut self, cmd: Cmd) -> Flow {
        match cmd {
            Cmd::Threads(reply) => {
                let list = self
                    .threads
                    .iter()
                    .map(|(&tid, t)| ThreadInfo {
                        tid,
                        name: procfs::thread_name(self.pid, tid),
                        stopped: t.stopped,
                    })
                    .collect();
                let _ = reply.send(Ok(list));
            }
            Cmd::Regs(tid, reply) => {
                let _ = reply.send(self.regs(tid));
            }
            Cmd::SetReg(tid, name, value, reply) => {
                let _ = reply.send(self.set_reg(tid, &name, value));
            }
            Cmd::SetWatchpoint(watchpoint, reply) => {
                let result = self
                    .set_watchpoint(watchpoint)
                    .map(|()| self.watchpoints.clone());
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::RemoveWatchpoint(addr, reply) => {
                let result = self
                    .remove_watchpoint(addr)
                    .map(|()| self.watchpoints.clone());
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::Watchpoints(reply) => {
                let _ = reply.send(Ok(self.watchpoints.clone()));
            }
            Cmd::Interrupt(reply) => {
                self.end_stepping();
                let result = self.halt();
                // What happened before the target stood still is told
                // before it is said to stand still.
                self.flush_calls();
                self.flush_hits();
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::Continue(reply) => {
                self.end_stepping();
                self.resume_all();
                let _ = reply.send(Ok(()));
                return self.flow();
            }
            Cmd::Step(tid, reply) => {
                self.end_stepping();
                let result = self.step(tid);
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::StepOver(tid, reply) => {
                self.end_stepping();
                let result = self.step_over(tid);
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::StepOut(tid, at_entry, reply) => {
                self.end_stepping();
                let result = self.raw_regs(tid).map(|raw| {
                    self.followed.clear();
                    self.trace = Some(Trace {
                        tid,
                        in_call: false,
                        floor: raw[regs::SP],
                        steps: 0,
                        home: at_entry.then(|| self.return_address(&raw)).flatten(),
                    });
                });
                let _ = reply.send(result);
            }
            Cmd::Followed(reply) => {
                let _ = reply.send(Ok(self.followed.iter().copied().collect()));
            }
            Cmd::RunTo(addr, reply) => {
                self.end_stepping();
                let condition = Condition {
                    tid: None,
                    min_sp: 0,
                };
                let result = self.set_temporary(addr, condition);
                if result.is_ok() {
                    self.resume_all();
                }
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::SetBreakpoint(addr, rule, reply) => {
                let result = self
                    .set_breakpoint(addr, rule)
                    .map(|()| self.user_breakpoints());
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::RemoveBreakpoint(addr, reply) => {
                let result = self
                    .remove_breakpoint(addr)
                    .map(|()| self.user_breakpoints());
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::Breakpoints(reply) => {
                let _ = reply.send(Ok(self.user_breakpoints()));
            }
            Cmd::Patches(reply) => {
                let patches = self
                    .breakpoints
                    .iter()
                    .filter_map(|(&addr, b)| Some((addr, b.saved.clone()?)))
                    .collect();
                let _ = reply.send(Ok(patches));
            }
            Cmd::TraceSyscalls(enabled, only, reply) => {
                let result = self.trace_syscalls(enabled, only);
                let _ = reply.send(result);
                return self.flow();
            }
            Cmd::Signals(stop, reply) => {
                let result = match stop {
                    Some(stop) => self.stop_on(stop),
                    None => Ok(()),
                };
                let _ = reply.send(result.map(|()| self.stops_on.clone()));
            }
            Cmd::DropSignal(reply) => {
                let _ = reply.send(self.drop_signal());
            }
            Cmd::Detach(reply) => {
                self.flush_calls();
                self.flush_hits();
                self.detach_all();
                let _ = reply.send(Ok(()));
                return Flow::Finished;
            }
        }
        Flow::Run
    }

    /// Collects pending events from a running target without blocking.
    fn pump(&mut self) -> Flow {
        let mut seen = false;
        let mut taken = 0;
        loop {
            if taken == PUMP_EVENTS {
                // A place many threads pass can keep events coming without
                // end; what the client asks has to be heard between them.
                self.quiet = 0;
                return Flow::Run;
            }
            let mut status = 0;
            // SAFETY: `status` is a valid out pointer.
            let tid = unsafe { libc::waitpid(-1, &mut status, WALL | WNOTHREAD | libc::WNOHANG) };
            if tid <= 0 {
                self.quiet = if seen {
                    0
                } else {
                    self.quiet.saturating_add(1)
                };
                return Flow::Run;
            }
            seen = true;
            taken += 1;
            let mut tid = tid;
            let outcome = self.record(tid, status);
            if matches!(
                outcome,
                Outcome::Stop {
                    reason: StopReason::Breakpoint,
                    ..
                }
            ) {
                // Another thread at the place one thread is waited for.
                match self.let_pass(tid) {
                    Passing::No => {}
                    Passing::Done => continue,
                    // What is made of a breakpoint below is made of the
                    // arrival of the thread that was waited for.
                    Passing::Arrived(waited) => tid = waited,
                }
            }
            match outcome {
                Outcome::Gone(exit) => {
                    if self.threads.is_empty() {
                        self.emit(Event::Exited {
                            pid: self.pid,
                            status: exit,
                        });
                        return Flow::Finished;
                    }
                }
                // A new thread's initial stop, a clone notification, or a
                // leftover interrupt: nothing the user asked to see.
                Outcome::Cloned
                | Outcome::Stop {
                    reason: StopReason::Interrupt,
                    ..
                } => self.resume(tid),
                Outcome::Stop {
                    reason: StopReason::Signal,
                    signal,
                } if !self.stops_on.contains(&signal) => {
                    // The thread a step out is following, on its way
                    // through a call.
                    if self.trace.as_ref().is_some_and(|trace| trace.tid == tid) {
                        self.note_delivered(tid, signal);
                    }
                    self.resume(tid)
                }
                Outcome::Stop { reason, signal } => {
                    let _ = self.halt();
                    if self.threads.is_empty() {
                        self.emit(Event::Exited {
                            pid: self.pid,
                            status: ExitStatus::Unknown,
                        });
                        return Flow::Finished;
                    }
                    let mut reason = reason;
                    if reason == StopReason::Breakpoint {
                        let mut hit = self.take_up(tid);
                        // A thread that was found on a breakpoint while
                        // the others were being stopped may be one that
                        // is stopped for. Left to run into it again, it
                        // could be found so every time, by threads that
                        // only pass, and never be heard. So what there is
                        // to make of each such arrival is made now.
                        while matches!(hit, Hit::Pass) {
                            let Some(other) = self.unheard() else { break };
                            tid = other;
                            hit = self.take_up(other);
                        }
                        match hit {
                            Hit::User => {}
                            Hit::StepDone => {
                                self.clear_temporary();
                                if let Some(trace) = &mut self.trace {
                                    // Back from a call inside a step-out,
                                    // which goes on stepping from here.
                                    trace.in_call = false;
                                    return Flow::Run;
                                }
                                reason = StopReason::Trap;
                            }
                            Hit::Pass => {
                                self.resume_all();
                                if self.threads.is_empty() {
                                    return Flow::Finished;
                                }
                                continue;
                            }
                        }
                    }
                    self.end_stepping();
                    let stop = self.stop_info(tid, reason, signal);
                    self.emit(Event::Stopped {
                        pid: self.pid,
                        stop,
                    });
                    return Flow::Run;
                }
            }
        }
    }

    /// Lets `tid` past the breakpoint it has run into, if that is one put
    /// there for another thread alone: the end of a call that thread was
    /// let run. Returns whether it was.
    ///
    /// Such a place can be one every thread of the program passes all the
    /// time. Stopping them all each time, as a breakpoint anyone might be
    /// stopped by needs, would bring the program to a crawl and leave this
    /// engine no time for anything else. Here only the thread waited for
    /// is held, so that it cannot slip by while the trap is out of memory
    /// for this one to step over; the rest run on, and are not wanted.
    fn let_pass(&mut self, tid: i32) -> Passing {
        let Ok(raw) = self.raw_regs(tid) else {
            return Passing::No;
        };
        let addr = raw[regs::PC];
        // The threads the breakpoint is there for: the one a step waits
        // for, and those whose noted calls come back to this place.
        let mut waited: Vec<i32> = match self.breakpoints.get(&addr) {
            Some(Breakpoint {
                user: false,
                temporary: None,
                ..
            }) => Vec::new(),
            Some(Breakpoint {
                user: false,
                temporary:
                    Some(Condition {
                        tid: Some(waited), ..
                    }),
                ..
            }) => vec![*waited],
            _ => return Passing::No,
        };
        waited.extend(self.awaited.iter().filter(|a| a.at == addr).map(|a| a.tid));
        waited.sort_unstable();
        waited.dedup();
        // One that nobody waits at any more is seen to with all stopped.
        if waited.is_empty() || waited.contains(&tid) {
            return Passing::No;
        }
        let mut held = Vec::new();
        for &other in &waited {
            if self.threads.get(&other).is_some_and(|t| !t.stopped) {
                let _ = ptrace(PTRACE_INTERRUPT, other, 0, 0);
                let outcome = self.wait_for(other, None);
                self.settle(other, outcome);
                held.push(other);
            }
        }
        self.disarm(addr);
        let _ = self.step(tid);
        self.arm(addr);
        self.resume(tid);
        // Found on a breakpoint itself, one of them has arrived. That is
        // taken up now: run into the breakpoint again it would be found
        // like this again, as long as others keep passing.
        let arrived = waited.iter().copied().find(|other| {
            self.threads
                .get(other)
                .is_some_and(|t| t.stopped && t.unheard)
        });
        if let Some(arrived) = arrived {
            return Passing::Arrived(arrived);
        }
        for other in held {
            self.resume(other);
        }
        Passing::Done
    }

    /// A stopped thread that stands on a breakpoint nothing has been made
    /// of yet.
    fn unheard(&self) -> Option<i32> {
        self.threads
            .iter()
            .find(|(_, t)| t.stopped && t.unheard)
            .map(|(&tid, _)| tid)
    }

    /// Makes of the breakpoint `tid` stands on all there is to make of
    /// its arrival there, once: notes the return of a call that was
    /// noted, applies the rule of a user's breakpoint, and says what the
    /// arrival means for the target. Called with every thread stopped.
    fn take_up(&mut self, tid: i32) -> Hit {
        if let Some(tracee) = self.threads.get_mut(&tid) {
            tracee.unheard = false;
        }
        let Ok(mut raw) = self.raw_regs(tid) else {
            return Hit::Pass;
        };
        let (addr, sp) = (raw[regs::PC], raw[regs::SP]);
        self.note_return(tid, &mut raw);
        // Whatever this thread was still to return to from further down
        // the stack than it now is, it left some other way.
        self.awaited.retain(|a| a.tid != tid || a.min_sp >= sp);
        let Some(breakpoint) = self.breakpoints.get(&addr) else {
            return Hit::Pass;
        };
        let step_done = breakpoint
            .temporary
            .is_some_and(|c| c.tid.map_or(true, |t| t == tid) && sp >= c.min_sp);
        let stop = breakpoint.user && self.apply_rule(addr, tid, &raw);
        self.drop_unwanted(addr);
        if stop {
            Hit::User
        } else if step_done {
            Hit::StepDone
        } else {
            Hit::Pass
        }
    }

    /// Works `work` out against the stopped thread whose registers are
    /// `raw`, with the target's memory to read.
    fn with_scene<T>(
        &mut self,
        tid: i32,
        raw: &[u64; regs::WORDS],
        work: impl FnOnce(&Scene) -> T,
    ) -> T {
        if self.mem.is_none() {
            self.mem = ProcMem::open(self.pid, false).ok();
        }
        let mem = self.mem.as_ref();
        let read =
            |addr: u64, buf: &mut [u8]| mem.and_then(|mem| mem.read(addr, buf).ok()).unwrap_or(0);
        work(&Scene {
            raw,
            tid,
            read: &read,
        })
    }

    /// Applies the rule of the user's breakpoint at `addr` to the arrival
    /// of `tid` there, and says whether the target stays stopped for it.
    fn apply_rule(&mut self, addr: u64, tid: i32, raw: &[u64; regs::WORDS]) -> bool {
        let Some(rule) = self.breakpoints.get(&addr).and_then(|b| b.rule.clone()) else {
            if let Some(breakpoint) = self.breakpoints.get_mut(&addr) {
                breakpoint.hits += 1;
            }
            return true;
        };
        let holds = match &rule.condition {
            Some(condition) => self.with_scene(tid, raw, |scene| condition.holds(scene)),
            None => Ok(true),
        };
        let Some(breakpoint) = self.breakpoints.get_mut(&addr) else {
            return false;
        };
        match holds {
            Ok(true) => {}
            Ok(false) => return false,
            // An arrival that cannot be judged is let by: a breakpoint
            // that only notes must never stop the program by surprise.
            Err(why) => {
                breakpoint.failed += 1;
                breakpoint.failure = Some(why);
                return false;
            }
        }
        breakpoint.hits += 1;
        let count = breakpoint.hits;
        let given = &rule.given;
        if count <= given.skip as u64 {
            return false;
        }
        let last = given.limit != 0 && count - given.skip as u64 >= given.limit as u64;
        if last {
            breakpoint.user = false;
            breakpoint.rule = None;
        }
        let values = self.with_scene(tid, raw, |scene| {
            rule.capture
                .iter()
                .map(|expr| captured(expr.eval(scene)))
                .collect()
        });
        self.note_hit(HitRecord {
            addr,
            tid,
            count,
            values,
            ret: None,
            last,
        });
        if let Err(why) = self.hook(addr, tid, count, &rule, raw) {
            self.fail(addr, why);
        }
        !given.log
    }

    /// Counts a failure of the rule of the breakpoint at `addr`, which
    /// the user is told of with the breakpoint.
    fn fail(&mut self, addr: u64, why: String) {
        if let Some(breakpoint) = self.breakpoints.get_mut(&addr) {
            breakpoint.failed += 1;
            breakpoint.failure = Some(why);
        }
    }

    /// Does what the rule of the breakpoint at `addr` does to the call
    /// `tid` is making, its arrival `count` there: changes what it is
    /// given, returns from it at once, or has its return seen to. A hook
    /// that cannot be worked out changes nothing at all of the call.
    fn hook(
        &mut self,
        addr: u64,
        tid: i32,
        count: u64,
        rule: &Arc<Rule>,
        raw: &[u64; regs::WORDS],
    ) -> std::result::Result<(), String> {
        let given = &rule.given;
        let mut fresh = *raw;
        // Every value is worked out from the registers as the thread came,
        // so that `arg0 = arg1` and `arg1 = arg0` swap the two.
        let set = self.with_scene(tid, raw, |scene| work_out(&rule.set, scene));
        let set = set.map_err(|why| format!("what it sets: {why}"))?;
        for (at, value) in set {
            fresh[at] = value;
        }
        let mut returned = false;
        if given.return_at_once {
            let at = self
                .return_place(raw)
                .map(|(at, _)| at)
                .filter(|&at| self.check_code(at).is_ok())
                .ok_or("where the function returns to could not be read, so it was run")?;
            fresh[regs::PC] = at;
            if !cfg!(target_arch = "aarch64") {
                // The return address the call pushed comes off the stack.
                fresh[regs::SP] += 8;
            }
            let back = self.with_scene(tid, &fresh, |scene| work_out(&rule.on_return, scene));
            let back = back.map_err(|why| format!("what it returns: {why}"))?;
            for (at, value) in back {
                fresh[at] = value;
            }
            returned = true;
        } else if given.returns || !rule.on_return.is_empty() {
            let awaited = self.await_return(addr, tid, count, &fresh, rule.clone());
            if !awaited && !rule.on_return.is_empty() {
                return Err(
                    "where the function returns to could not be watched, so what it returns \
                     was left as it was"
                        .into(),
                );
            }
        }
        if fresh != *raw {
            self.write_regs(tid, &mut fresh)
                .map_err(|e| format!("the registers could not be written: {e}"))?;
            // Back where the call was made from, the thread may stand on
            // another breakpoint, which it is to run into, not step past.
            if self.breakpoints.contains_key(&fresh[regs::PC]) && fresh[regs::PC] != addr {
                if let Some(tracee) = self.threads.get_mut(&tid) {
                    tracee.unheard = true;
                }
            }
        }
        if returned && given.returns {
            self.note_hit(HitRecord {
                addr,
                tid,
                count,
                values: Vec::new(),
                ret: self.result_word().map(|index| fresh[index]),
                last: false,
            });
        }
        Ok(())
    }

    /// The word of the registers a function returns its value in.
    fn result_word(&self) -> Option<usize> {
        if self.narrow {
            regs::narrow::index("r0")
        } else if cfg!(target_arch = "aarch64") {
            regs::index("x0")
        } else {
            regs::index("rax")
        }
    }

    /// Where a thread standing on a function's first instruction returns
    /// to, and for a 32-bit ARM thread whether that is Thumb code.
    fn return_place(&self, raw: &[u64; regs::WORDS]) -> Option<(u64, bool)> {
        if cfg!(target_arch = "aarch64") {
            // x30, or lr of a 32-bit thread.
            let (at, thumb) = code_at(self.narrow, raw[regs::narrow::LR]);
            if self.narrow || self.check_code(at).is_ok() {
                return Some((at, thumb));
            }
            // Past the instruction that signs it, the address carries an
            // authentication code above the bits that are address.
            let highest = procfs::maps(self.pid).ok()?.iter().map(|r| r.end).max()?;
            return Some((at & unwind::address_mask(highest), false));
        }
        let mut word = [0u8; 8];
        let mem = ProcMem::open(self.pid, false).ok()?;
        (mem.read(raw[regs::SP], &mut word).ok()? == 8).then(|| (u64::from_le_bytes(word), false))
    }

    /// Has the return of the call `tid` is making seen to when it comes:
    /// the thread stands on the first instruction of the function the
    /// breakpoint at `from` is on, as that breakpoint's arrival `count`.
    /// Returns whether it will be.
    fn await_return(
        &mut self,
        from: u64,
        tid: i32,
        count: u64,
        raw: &[u64; regs::WORDS],
        rule: Arc<Rule>,
    ) -> bool {
        if self.awaited.len() >= MAX_AWAITED {
            return false;
        }
        let Some((at, thumb)) = self.return_place(raw) else {
            return false;
        };
        if self.check_code(at).is_err() {
            return false;
        }
        // It gets its trap when the target next runs.
        self.breakpoints
            .entry(at)
            .or_insert(Breakpoint::bare(thumb));
        self.awaited.push(Awaited {
            tid,
            at,
            min_sp: raw[regs::SP],
            from,
            count,
            rule,
        });
        true
    }

    /// Sees to the return of every call of `tid` that was awaited and
    /// that comes back to where the thread now stands, with the stack
    /// back where it was: notes what it returns, and makes the changes a
    /// hook makes there, to the thread and to `raw`. A function that
    /// ended by jumping to another has returned with that one: both come
    /// back here at once.
    fn note_return(&mut self, tid: i32, raw: &mut [u64; regs::WORDS]) {
        if self.awaited.is_empty() {
            return;
        }
        let (pc, sp) = (raw[regs::PC], raw[regs::SP]);
        let back = |a: &Awaited| a.tid == tid && a.at == pc && sp >= a.min_sp;
        if !self.awaited.iter().any(back) {
            return;
        }
        let ret_at = self.result_word();
        let (mut returned, waiting): (Vec<Awaited>, Vec<Awaited>) =
            std::mem::take(&mut self.awaited)
                .into_iter()
                .partition(back);
        self.awaited = waiting;
        // The call made last, deepest in the stack, is the first to end.
        returned.reverse();
        returned.sort_by_key(|a| a.min_sp);
        let came = *raw;
        let mut hooked = Vec::new();
        for call in returned {
            if call.rule.given.returns {
                // What the function returned, before a hook changed it.
                self.note_hit(HitRecord {
                    addr: call.from,
                    tid,
                    count: call.count,
                    values: Vec::new(),
                    ret: ret_at.map(|index| raw[index]),
                    last: false,
                });
            }
            if call.rule.on_return.is_empty() {
                continue;
            }
            hooked.push(call.from);
            let back = self.with_scene(tid, raw, |scene| work_out(&call.rule.on_return, scene));
            match back {
                Ok(back) => {
                    for (at, value) in back {
                        raw[at] = value;
                    }
                }
                Err(why) => self.fail(call.from, format!("what it returns: {why}")),
            }
        }
        if *raw != came {
            if let Err(e) = self.write_regs(tid, raw) {
                for from in hooked {
                    self.fail(
                        from,
                        format!("the registers could not be written where it returned: {e}"),
                    );
                }
                *raw = came;
            }
        }
    }

    /// Whether anything still stands on the breakpoint at `addr`.
    fn wanted(&self, addr: u64) -> bool {
        self.breakpoints
            .get(&addr)
            .is_some_and(|b| b.user || b.temporary.is_some())
            || self.awaited.iter().any(|a| a.at == addr)
    }

    /// Takes the breakpoint at `addr` away if nothing stands on it any
    /// more. Only called while the target is stopped.
    fn drop_unwanted(&mut self, addr: u64) {
        if self.breakpoints.contains_key(&addr) && !self.wanted(addr) {
            self.disarm(addr);
            self.breakpoints.remove(&addr);
        }
    }

    /// Takes away every breakpoint nothing stands on any more. Only
    /// called while the target is stopped.
    fn sweep(&mut self) {
        let addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in addrs {
            self.drop_unwanted(addr);
        }
    }

    /// Forgets a thread that is gone, and what was waited for from it.
    fn forget(&mut self, tid: i32) {
        self.threads.remove(&tid);
        self.awaited.retain(|a| a.tid != tid);
        if self.reported.is_some_and(|(of, _)| of == tid) {
            self.reported = None;
        }
    }

    /// Updates thread state from a wait status.
    fn record(&mut self, tid: i32, status: c_int) -> Outcome {
        if libc::WIFEXITED(status) {
            self.forget(tid);
            return Outcome::Gone(ExitStatus::Code(libc::WEXITSTATUS(status)));
        }
        if libc::WIFSIGNALED(status) {
            self.forget(tid);
            return Outcome::Gone(ExitStatus::Signal(libc::WTERMSIG(status)));
        }
        if !libc::WIFSTOPPED(status) {
            return Outcome::Stop {
                reason: StopReason::Interrupt,
                signal: 0,
            };
        }
        let signal = libc::WSTOPSIG(status);
        let event = (status >> 16) & 0xffff;
        self.threads.entry(tid).or_insert(Tracee::new(true)).stopped = true;

        match event {
            PTRACE_EVENT_CLONE => {
                let mut new_tid: libc::c_ulong = 0;
                if ptrace(PTRACE_GETEVENTMSG, tid, 0, &mut new_tid as *mut _ as usize).is_ok() {
                    self.threads
                        .entry(new_tid as i32)
                        .or_insert(Tracee::new(false));
                }
                Outcome::Cloned
            }
            // PTRACE_INTERRUPT, a new thread's first stop, or a group stop.
            PTRACE_EVENT_STOP => Outcome::Stop {
                reason: StopReason::Interrupt,
                signal: 0,
            },
            // Nothing to show for itself: the thread goes on once the call
            // is noted.
            0 if signal == SYSCALL_STOP => {
                self.note_syscall(tid);
                Outcome::Stop {
                    reason: StopReason::Interrupt,
                    signal: 0,
                }
            }
            0 if signal == libc::SIGTRAP => Outcome::Stop {
                reason: if self.landed_on_breakpoint(tid) {
                    StopReason::Breakpoint
                } else if self.landed_on_watchpoint(tid) {
                    StopReason::Watchpoint
                } else {
                    StopReason::Trap
                },
                signal: 0,
            },
            // Another process asking for a dump of this one's threads, as
            // Android does of an app that does not answer. The helper
            // that makes the dump has to attach as a debugger, which it
            // cannot while this one is; left to arrive, the request only
            // takes the thread off into a handler that waits for it.
            0 if signal == DUMP_REQUEST && sender(tid).is_some_and(|from| from != self.pid) => {
                Outcome::Stop {
                    reason: StopReason::Interrupt,
                    signal: 0,
                }
            }
            0 => {
                if let Some(tracee) = self.threads.get_mut(&tid) {
                    tracee.pending_signal = signal;
                }
                Outcome::Stop {
                    reason: StopReason::Signal,
                    signal,
                }
            }
            _ => Outcome::Stop {
                reason: StopReason::Interrupt,
                signal: 0,
            },
        }
    }

    /// Blocks until `tid` reports, or until `deadline` passes.
    fn wait_for(&mut self, tid: i32, deadline: Option<Instant>) -> Option<Outcome> {
        let mut polls = 0u32;
        loop {
            let mut status = 0;
            let flags = WALL | WNOTHREAD | if deadline.is_some() { libc::WNOHANG } else { 0 };
            // SAFETY: `status` is a valid out pointer.
            let ret = unsafe { libc::waitpid(tid, &mut status, flags) };
            if ret == tid {
                return Some(self.record(tid, status));
            }
            if ret == -1 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // ECHILD: the thread is no longer ours to wait for.
                self.forget(tid);
                return Some(Outcome::Gone(ExitStatus::Unknown));
            }
            polls += 1;
            if polls < STEP_SPINS {
                std::hint::spin_loop();
                continue;
            }
            match deadline {
                Some(d) if Instant::now() >= d => return None,
                _ => thread::sleep(Duration::from_micros(200)),
            }
        }
    }

    /// Stops every running thread and waits until all are stopped.
    fn stop_all(&mut self) -> Result<()> {
        loop {
            let running: Vec<i32> = self
                .threads
                .iter()
                .filter(|(_, t)| !t.stopped)
                .map(|(&tid, _)| tid)
                .collect();
            if running.is_empty() {
                break;
            }
            // All are told before any is waited for, so that they stop
            // side by side: told and waited for one at a time, a program
            // with a hundred threads takes a hundred times as long to
            // stop, each time it has to. A thread that is already gone is
            // reaped by the wait below.
            for &tid in &running {
                let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
            }
            for tid in running {
                let outcome = self.wait_for(tid, None);
                self.settle(tid, outcome);
            }
        }
        if self.threads.is_empty() {
            return Err(Error::Exited);
        }
        Ok(())
    }

    /// Sees to a thread that was stopped along with the others not being
    /// left with a breakpoint's trap nobody has heard of.
    ///
    /// A thread can run into a breakpoint in the very moment it is told
    /// to stop. The kernel then reports the stop and keeps the trap for
    /// when the thread next runs, by which time the breakpoint may be
    /// gone: the trap would look like a stop out of nowhere, and on x86
    /// the thread would go on from the middle of an instruction. So a
    /// thread that stands on a trap is let run into it here and now, and
    /// is marked as having hit a breakpoint that is still to be handled.
    fn settle(&mut self, tid: i32, outcome: Option<Outcome>) {
        let mut outcome = outcome;
        if matches!(
            outcome,
            Some(Outcome::Stop {
                reason: StopReason::Interrupt,
                ..
            })
        ) && self.on_trap(tid)
        {
            if let Some(tracee) = self.threads.get_mut(&tid) {
                let signal = std::mem::take(&mut tracee.pending_signal);
                tracee.stopped = false;
                let _ = ptrace(PTRACE_CONT, tid, 0, signal as usize);
            }
            outcome = self.wait_for(tid, Some(Instant::now() + TRAP_WAIT));
            if outcome.is_none() {
                // It did not trap after all: stop it as before.
                let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
                outcome = self.wait_for(tid, None);
            }
        }
        let hit = matches!(
            outcome,
            Some(Outcome::Stop {
                reason: StopReason::Breakpoint,
                ..
            })
        );
        if let Some(tracee) = self.threads.get_mut(&tid) {
            tracee.unheard = hit;
        }
    }

    /// Whether a stopped thread stands where a breakpoint's trap is in
    /// memory, about to run into it or just past it with that to report.
    fn on_trap(&mut self, tid: i32) -> bool {
        let Ok(raw) = self.raw_regs(tid) else {
            return false;
        };
        let pc = raw[regs::PC];
        [pc, pc.wrapping_sub(Arch::NATIVE.pc_after_trap())]
            .iter()
            .any(|addr| {
                self.breakpoints
                    .get(addr)
                    .is_some_and(|b| b.saved.is_some())
            })
    }

    fn resume(&mut self, tid: i32) {
        self.sync_watchpoints(tid);
        if self.reported.is_some_and(|(of, _)| of == tid) {
            self.reported = None;
        }
        if let Some(t) = self.threads.get_mut(&tid) {
            let signal = std::mem::take(&mut t.pending_signal);
            t.stopped = false;
            t.unheard = false;
            t.watch_hit = None;
            let request = if self.syscalls.is_some() {
                PTRACE_SYSCALL
            } else {
                PTRACE_CONT
            };
            // ESRCH here means the thread died; its exit is reaped by pump().
            let _ = ptrace(request, tid, 0, signal as usize);
        }
    }

    fn stopped_threads(&self) -> Vec<i32> {
        self.threads
            .iter()
            .filter(|(_, t)| t.stopped)
            .map(|(&tid, _)| tid)
            .collect()
    }

    /// Resumes every stopped thread, with the breakpoints in place.
    fn resume_all(&mut self) {
        if !self.breakpoints.is_empty() {
            // A thread waiting on a breakpoint's address has to execute the
            // real instruction first, or it would trap without moving.
            // Not one whose arrival there nothing has been made of: that
            // one is to trap, so that it is handled like any other.
            for tid in self.stopped_threads() {
                let heard = self.threads.get(&tid).is_some_and(|t| !t.unheard);
                let on_breakpoint = self
                    .raw_regs(tid)
                    .is_ok_and(|raw| self.breakpoints.contains_key(&raw[regs::PC]));
                if on_breakpoint && heard {
                    let _ = self.step(tid);
                }
            }
            let addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
            for addr in addrs {
                self.arm(addr);
            }
        }
        for tid in self.stopped_threads() {
            self.resume(tid);
        }
    }

    /// Stops every thread and takes the breakpoints out of memory.
    fn halt(&mut self) -> Result<()> {
        let result = self.stop_all();
        self.disarm_all();
        result
    }

    /// Writes the trap for the breakpoint at `addr`, keeping what it
    /// replaces. A breakpoint whose page has gone away stays unarmed.
    fn arm(&mut self, addr: u64) {
        let Some(breakpoint) = self.breakpoints.get(&addr) else {
            return;
        };
        if breakpoint.saved.is_some() {
            return;
        }
        let thumb = breakpoint.thumb;
        let Ok(mem) = ProcMem::open(self.pid, true) else {
            return;
        };
        // How long the trap is can depend on what it replaces.
        let mut original = vec![0u8; 4];
        let seen = mem.read(addr, &mut original).unwrap_or(0);
        let trap = self.trap(thumb, &original[..seen]);
        original.truncate(trap.len());
        if seen >= trap.len() && mem.write(addr, trap).ok() == Some(trap.len()) {
            if let Some(breakpoint) = self.breakpoints.get_mut(&addr) {
                breakpoint.saved = Some(original);
            }
        }
    }

    fn disarm(&mut self, addr: u64) {
        let Some(original) = self.breakpoints.get_mut(&addr).and_then(|b| b.saved.take()) else {
            return;
        };
        if let Ok(mem) = ProcMem::open(self.pid, true) {
            let _ = mem.write(addr, &original);
        }
    }

    fn disarm_all(&mut self) {
        let addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in addrs {
            self.disarm(addr);
        }
    }

    fn user_breakpoints(&self) -> Vec<BreakpointInfo> {
        self.breakpoints
            .iter()
            .filter(|(_, b)| b.user)
            .map(|(&addr, b)| BreakpointInfo {
                addr,
                rule: b
                    .rule
                    .as_ref()
                    .map(|rule| rule.given.clone())
                    .unwrap_or_default(),
                hits: b.hits,
                failed: b.failed,
                failure: b.failure.clone(),
            })
            .collect()
    }

    /// Reads a rule as it was given, so that what is wrong with it is
    /// told before the breakpoint is set. `None` for the rule of a
    /// breakpoint that just stops.
    fn compile(&self, given: BreakRule) -> Result<Option<Arc<Rule>>> {
        if given.is_plain() {
            return Ok(None);
        }
        let wrong = |what: String| Err(Error::BadRequest(what));
        if given.capture.len() > MAX_CAPTURES {
            return wrong(format!("a breakpoint notes at most {MAX_CAPTURES} things"));
        }
        if given.returns && !given.log {
            return wrong(
                "what a function returns is noted only by a breakpoint that logs; one that \
                 stops is asked with a breakpoint where the function returns to"
                    .into(),
            );
        }
        if given.set.len() > MAX_CAPTURES || given.on_return.len() > MAX_CAPTURES {
            return wrong(format!(
                "a breakpoint sets at most {MAX_CAPTURES} registers on arrival, and as many \
                 where the call returns"
            ));
        }
        if given.return_at_once {
            if self.narrow {
                return wrong(
                    "a call of a 32-bit program cannot be returned from at once yet; set \
                     what it returns instead"
                        .into(),
                );
            }
            if !given.log {
                return wrong(
                    "a breakpoint that returns from the call at once has to log, and let the \
                     program run on: stopped there, the call would be half gone"
                        .into(),
                );
            }
        }
        let read = |source: &str, what: &str| {
            if source.len() > MAX_EXPRESSION {
                return Err(Error::BadRequest(format!(
                    "{what} is longer than {MAX_EXPRESSION} characters"
                )));
            }
            Expr::parse(source, self.narrow)
                .map_err(|why| Error::BadRequest(format!("{what} `{source}`: {why}")))
        };
        let condition = match given.condition.trim() {
            "" => None,
            source => {
                let condition = read(source, "the condition")?;
                if condition.is_text() {
                    return wrong(format!(
                        "the condition `{source}` comes to a text, not to yes or no; compare \
                         it with one, as in {source} == \"name\""
                    ));
                }
                Some(condition)
            }
        };
        let capture = given
            .capture
            .iter()
            .map(|source| read(source.trim(), "what to note"))
            .collect::<Result<Vec<Expr>>>()?;
        let assign = |sources: &[String], what: &str| {
            sources
                .iter()
                .map(|source| {
                    let source = source.trim();
                    if source.len() > MAX_EXPRESSION {
                        return Err(Error::BadRequest(format!(
                            "{what} is longer than {MAX_EXPRESSION} characters"
                        )));
                    }
                    Assignment::parse(source, self.narrow)
                        .map_err(|why| Error::BadRequest(format!("{what} `{source}`: {why}")))
                })
                .collect::<Result<Vec<Assignment>>>()
        };
        let set = assign(&given.set, "what to set")?;
        let on_return = assign(&given.on_return, "what to set where it returns")?;
        Ok(Some(Arc::new(Rule {
            given,
            condition,
            capture,
            set,
            on_return,
        })))
    }

    /// Fails unless an instruction can be read at `addr`.
    fn check_code(&self, addr: u64) -> Result<()> {
        // The shortest instruction of the target, or of the trap for it.
        let shortest = if self.narrow {
            2
        } else {
            Arch::NATIVE.trap().len()
        };
        let mut probe = vec![0u8; shortest];
        match ProcMem::open(self.pid, false)?.read(addr, &mut probe) {
            Ok(n) if n == probe.len() => Ok(()),
            _ => Err(Error::MemoryFault { addr }),
        }
    }

    /// Runs `change` on the breakpoint table with every thread stopped,
    /// then lets the threads that were running run again.
    fn with_target_paused(&mut self, change: impl FnOnce(&mut Self)) -> Result<()> {
        let running: Vec<i32> = self
            .threads
            .iter()
            .filter(|(_, t)| !t.stopped)
            .map(|(&tid, _)| tid)
            .collect();
        if !running.is_empty() {
            self.stop_all()?;
        }
        change(self);
        for tid in running {
            self.resume(tid);
        }
        Ok(())
    }

    fn set_breakpoint(&mut self, addr: u64, rule: BreakRule) -> Result<()> {
        let rule = self.compile(rule)?;
        let (addr, thumb) = code_at(self.narrow, addr);
        self.check_code(addr)?;
        let running = self.threads.values().any(|t| !t.stopped);
        let mut armed = false;
        self.with_target_paused(|engine| {
            let fresh = !engine.breakpoints.contains_key(&addr);
            engine
                .breakpoints
                .entry(addr)
                .or_insert(Breakpoint::bare(thumb));
            // Readable code is not always writable: a shared mapping, such
            // as a JIT's code cache, refuses the trap. Find out now rather
            // than keep a breakpoint that can never be reached.
            engine.arm(addr);
            armed = engine.breakpoints[&addr].saved.is_some();
            if !armed {
                if fresh {
                    engine.breakpoints.remove(&addr);
                }
                return;
            }
            if !running {
                engine.disarm(addr);
            }
            if let Some(breakpoint) = engine.breakpoints.get_mut(&addr) {
                breakpoint.user = true;
                breakpoint.rule = rule;
                breakpoint.hits = 0;
                breakpoint.failed = 0;
                breakpoint.failure = None;
            }
            // Calls the breakpoint that was here noted are its own.
            engine.awaited.retain(|a| a.from != addr);
            engine.sweep();
        })?;
        if armed {
            Ok(())
        } else {
            Err(Error::MemoryFault { addr })
        }
    }

    fn remove_breakpoint(&mut self, addr: u64) -> Result<()> {
        let (addr, _) = code_at(self.narrow, addr);
        if !self.breakpoints.get(&addr).is_some_and(|b| b.user) {
            return Err(Error::BadRequest(format!("no breakpoint at {addr:#x}")));
        }
        self.with_target_paused(|engine| {
            if let Some(breakpoint) = engine.breakpoints.get_mut(&addr) {
                breakpoint.user = false;
                breakpoint.rule = None;
            }
            // Nor is the return of the calls it noted waited for.
            engine.awaited.retain(|a| a.from != addr);
            engine.sweep();
        })
    }

    /// Sets the breakpoint a step or run-to stops at. Only called while
    /// the target is stopped.
    fn set_temporary(&mut self, addr: u64, condition: Condition) -> Result<()> {
        let (addr, thumb) = code_at(self.narrow, addr);
        self.check_code(addr)?;
        self.breakpoints
            .entry(addr)
            .or_insert(Breakpoint::bare(thumb))
            .temporary = Some(condition);
        Ok(())
    }

    fn clear_temporary(&mut self) {
        let addrs: Vec<u64> = self
            .breakpoints
            .iter()
            .filter(|(_, b)| b.temporary.is_some())
            .map(|(&addr, _)| addr)
            .collect();
        for addr in addrs {
            if let Some(breakpoint) = self.breakpoints.get_mut(&addr) {
                breakpoint.temporary = None;
            }
            self.drop_unwanted(addr);
        }
    }

    /// Sets which signals stop the target.
    fn stop_on(&mut self, mut signals: Vec<i32>) -> Result<()> {
        signals.sort_unstable();
        signals.dedup();
        if let Some(&bad) = signals
            .iter()
            .find(|s| !(1..=signal::LAST).contains(*s) || signal::NOT_TO_STOP_ON.contains(*s))
        {
            return Err(Error::BadRequest(if (1..=signal::LAST).contains(&bad) {
                format!(
                    "{} cannot be stopped on: the kernel acts on it itself, or it is what \
                     breakpoints and steps are made of",
                    signal::label(bad)
                )
            } else {
                format!(
                    "there is no signal {bad}; they are numbered 1 to {}",
                    signal::LAST
                )
            }));
        }
        self.stops_on = signals;
        Ok(())
    }

    /// Forgets the signal the target last stopped for.
    fn drop_signal(&mut self) -> Result<()> {
        let dropped = self.reported.take().is_some_and(|(tid, signal)| {
            self.threads.get_mut(&tid).is_some_and(|t| {
                let held = t.stopped && t.pending_signal == signal;
                if held {
                    t.pending_signal = 0;
                }
                held
            })
        });
        if dropped {
            Ok(())
        } else {
            Err(Error::BadRequest(
                "the target is not stopped for a signal that is still to be handed to it".into(),
            ))
        }
    }

    /// Forgets a step-over, run-to or step-out that is under way.
    fn end_stepping(&mut self) {
        self.trace = None;
        if self.breakpoints.values().any(|b| b.temporary.is_some()) {
            // Taking a trap out of memory needs the threads stopped.
            let _ = self.with_target_paused(Self::clear_temporary);
        }
    }

    /// Whether the trap `tid` just reported was one of our breakpoints. If
    /// so, the pc is put back on the breakpoint's address.
    fn landed_on_breakpoint(&mut self, tid: i32) -> bool {
        let Ok(mut raw) = self.raw_regs(tid) else {
            return false;
        };
        let addr = raw[regs::PC].wrapping_sub(Arch::NATIVE.pc_after_trap());
        if !self
            .breakpoints
            .get(&addr)
            .is_some_and(|b| b.saved.is_some())
        {
            return false;
        }
        if raw[regs::PC] != addr {
            raw[regs::PC] = addr;
            let _ = self.write_regs(tid, &mut raw);
        }
        true
    }

    /// Gives a stopped thread the current watchpoints, if it has older ones.
    /// Threads start without any, so this is what covers new threads.
    fn sync_watchpoints(&mut self, tid: i32) {
        let version = self.watch_version;
        let Some(tracee) = self.threads.get_mut(&tid) else {
            return;
        };
        if tracee.watch_version != version {
            tracee.watch_version = version;
            let _ = watch::apply(tid, &self.watchpoints);
        }
    }

    /// Writes the watchpoint list to every thread's debug registers.
    fn apply_watchpoints(&mut self) -> Result<()> {
        self.watch_version += 1;
        let version = self.watch_version;
        let mut failure = None;
        self.with_target_paused(|engine| {
            let tids: Vec<i32> = engine.threads.keys().copied().collect();
            for tid in tids {
                match watch::apply(tid, &engine.watchpoints) {
                    Ok(()) => {
                        if let Some(tracee) = engine.threads.get_mut(&tid) {
                            tracee.watch_version = version;
                        }
                    }
                    // The thread is gone; its exit is reaped elsewhere.
                    Err(e) if is_esrch(&e) => {}
                    Err(e) => {
                        failure.get_or_insert(e);
                    }
                }
            }
        })?;
        match failure {
            None => Ok(()),
            Some(source) => Err(Error::Os {
                op: "setting the watchpoint",
                source,
            }),
        }
    }

    /// Replaces the watchpoint list, going back to the old one if the
    /// processor does not take the new.
    fn change_watchpoints(&mut self, list: Vec<Watchpoint>) -> Result<()> {
        let before = std::mem::replace(&mut self.watchpoints, list);
        self.apply_watchpoints().map_err(|e| {
            self.watchpoints = before;
            let _ = self.apply_watchpoints();
            e
        })
    }

    fn set_watchpoint(&mut self, watchpoint: Watchpoint) -> Result<()> {
        watch::validate(&watchpoint).map_err(Error::BadRequest)?;
        let mut list = self.watchpoints.clone();
        list.retain(|w| w.addr != watchpoint.addr);
        if list.len() >= watch::MAX_WATCHPOINTS {
            return Err(Error::BadRequest(format!(
                "at most {} watchpoints can be set",
                watch::MAX_WATCHPOINTS
            )));
        }
        list.push(watchpoint);
        self.change_watchpoints(list)
    }

    fn remove_watchpoint(&mut self, addr: u64) -> Result<()> {
        let mut list = self.watchpoints.clone();
        list.retain(|w| w.addr != addr);
        if list.len() == self.watchpoints.len() {
            return Err(Error::BadRequest(format!("no watchpoint at {addr:#x}")));
        }
        self.change_watchpoints(list)
    }

    /// Whether the trap `tid` just reported came from a watchpoint.
    fn landed_on_watchpoint(&mut self, tid: i32) -> bool {
        if self.watchpoints.is_empty() {
            return false;
        }
        let hit = watch::hit(tid, &self.watchpoints);
        if let Some(tracee) = self.threads.get_mut(&tid) {
            tracee.watch_hit = hit;
        }
        hit.is_some()
    }

    /// Completes a watchpoint stop on `tid` and returns the watchpoint's
    /// address. Where the processor stops before the access, the thread is
    /// stepped through it with its watchpoints off, so that a stop always
    /// shows memory after the access, and resuming does not hit it again.
    fn finish_watch(&mut self, tid: i32) -> Option<u64> {
        let addr = self.threads.get_mut(&tid)?.watch_hit.take()?;
        if watch::STOPS_BEFORE_ACCESS {
            let _ = watch::apply(tid, &[]);
            if let Some(tracee) = self.threads.get_mut(&tid) {
                tracee.stopped = false;
            }
            if ptrace(PTRACE_SINGLESTEP, tid, 0, 0).is_ok()
                && self
                    .wait_for(tid, Some(Instant::now() + STEP_TIMEOUT))
                    .is_none()
            {
                let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
                self.wait_for(tid, None);
            }
            if let Some(tracee) = self.threads.get_mut(&tid) {
                tracee.watch_hit = None;
            }
            let _ = watch::apply(tid, &self.watchpoints);
        }
        Some(addr)
    }

    /// Where `tid` stands, as a stop to report.
    fn stop_info(&mut self, tid: i32, reason: StopReason, signal: c_int) -> StopInfo {
        let (addr, sender) = match reason {
            StopReason::Watchpoint => (self.finish_watch(tid), None),
            StopReason::Signal => {
                // What `drop_signal` is asked to forget.
                self.reported = Some((tid, signal));
                (fault_address(tid, signal), sender(tid))
            }
            _ => (None, None),
        };
        StopInfo {
            tid,
            reason,
            signal,
            pc: self.pc(tid),
            addr,
            sender,
            delivered: std::mem::take(&mut self.delivered),
        }
    }

    /// Keeps, for the stop that ends the step under way, that `tid` is
    /// about to be given `signal`.
    fn note_delivered(&mut self, tid: i32, signal: c_int) {
        // A step that never ends should not collect these for ever.
        if self.delivered.len() < 16 {
            self.delivered.push(DeliveredSignal {
                signal,
                sender: sender(tid).unwrap_or(0),
            });
        }
    }

    fn set_reg(&mut self, tid: i32, name: &str, value: u64) -> Result<Registers> {
        let index = if self.narrow {
            regs::narrow::index(name)
        } else {
            regs::index(name)
        };
        let index = index
            .ok_or_else(|| Error::BadRequest(format!("there is no register called {name}")))?;
        if self.narrow && value > u32::MAX as u64 {
            return Err(Error::BadRequest(format!(
                "{value:#x} does not fit a register of a 32-bit process"
            )));
        }
        let mut raw = self.raw_regs(tid)?;
        raw[index] = value;
        if self.narrow && index == regs::PC {
            // Going to an odd address is how this processor enters Thumb
            // code; the program counter itself is always even.
            raw[regs::PC] = value & !1;
            if value & 1 == 1 {
                raw[regs::narrow::CPSR] |= regs::narrow::THUMB;
            }
        }
        self.write_regs(tid, &mut raw)?;
        self.regs(tid)
    }

    /// The instruction at `addr`, if its bytes can be read, and whether it
    /// is one to run to its end instead of stepping: a call, or a system
    /// call, which may wait for a thread that a step would hold still.
    fn instruction_at(&self, addr: u64, thumb: bool) -> Option<(Decoded, bool)> {
        let mut bytes = vec![0u8; Arch::NATIVE.max_len()];
        let n = ProcMem::open(self.pid, false)
            .ok()?
            .read(addr, &mut bytes)
            .ok()?;
        if self.narrow {
            let insn = arm32::decode(mode(thumb), &bytes[..n], addr);
            let run =
                insn.kind == InstructionKind::Call || arm32::is_syscall(mode(thumb), &bytes[..n]);
            return Some((insn, run));
        }
        let insn = disasm::decode(Arch::NATIVE, &bytes[..n], addr);
        let run =
            insn.kind == InstructionKind::Call || disasm::is_syscall(Arch::NATIVE, &bytes[..n]);
        Some((insn, run))
    }

    /// Steps `tid` once, or, if it stands on a call or a system call,
    /// starts running it to the instruction after and returns `None`.
    fn step_over(&mut self, tid: i32) -> Result<Option<StopInfo>> {
        let raw = self.raw_regs(tid)?;
        let pc = raw[regs::PC];
        let thumb = self.in_thumb(&raw);
        match self.instruction_at(pc, thumb) {
            Some((insn, true)) => {
                let condition = Condition {
                    tid: Some(tid),
                    min_sp: raw[regs::SP],
                };
                // The call comes back to code of the kind it was made from.
                self.set_temporary(pc + insn.len as u64 + thumb as u64, condition)?;
                self.resume_all();
                Ok(None)
            }
            _ => self.step(tid).map(Some),
        }
    }

    /// Carries a step-out forward for a short while.
    fn advance_trace(&mut self) -> Flow {
        let tid = match self.trace {
            Some(Trace {
                tid,
                in_call: false,
                ..
            }) => tid,
            _ => return Flow::Run,
        };
        let until = Instant::now() + TRACE_SLICE;
        loop {
            let stop = match self.trace_step(tid) {
                Ok(None)
                    if Instant::now() < until
                        && matches!(self.trace, Some(Trace { in_call: false, .. })) =>
                {
                    continue
                }
                Ok(None) => return self.flow(),
                Ok(Some(stop)) => stop,
                Err(_) => {
                    // The thread is gone. If others are left, say where
                    // things stand so the client is not left waiting.
                    self.end_stepping();
                    let Some(&other) = self.threads.keys().next() else {
                        return Flow::Finished;
                    };
                    self.stop_info(other, StopReason::Interrupt, 0)
                }
            };
            self.end_stepping();
            self.emit(Event::Stopped {
                pid: self.pid,
                stop,
            });
            return Flow::Run;
        }
    }

    /// Where a thread standing on a function's first instruction returns
    /// to: what the call that brought it there left for it.
    fn return_address(&self, raw: &[u64; regs::WORDS]) -> Option<u64> {
        self.return_place(raw).map(|(addr, _)| addr)
    }

    /// One move of a step-out. Returns the stop that ends it, or `None`
    /// while it goes on.
    fn trace_step(&mut self, tid: i32) -> Result<Option<StopInfo>> {
        let raw = self.raw_regs(tid)?;
        let pc = raw[regs::PC];
        let thumb = self.in_thumb(&raw);
        let Some((insn, run)) = self.instruction_at(pc, thumb) else {
            // Nothing readable here to step through.
            return Ok(Some(self.stop_info(tid, StopReason::Trap, 0)));
        };
        if self.followed.len() == FOLLOWED {
            self.followed.pop_front();
        }
        self.followed.push_back(pc);
        let floor = match &mut self.trace {
            Some(trace) => {
                trace.steps += 1;
                if trace.steps > TRACE_STEPS {
                    // Not a finished step: the function has not returned.
                    return Ok(Some(self.stop_info(tid, StopReason::Interrupt, 0)));
                }
                // Back where the function was called from, with nothing
                // of it left on the stack. On x86 the return address was
                // on the stack itself, and is off it now.
                let above = raw[regs::SP] >= trace.floor + cfg!(target_arch = "x86_64") as u64;
                if trace.steps > 1 && trace.home == Some(pc) && above {
                    return Ok(Some(self.stop_info(tid, StopReason::Trap, 0)));
                }
                trace.floor
            }
            None => 0,
        };
        let next = pc + insn.len as u64;
        match insn.kind {
            InstructionKind::Return => {
                let stop = self.step(tid)?;
                // One made on a condition that did not hold has only gone
                // on to the next instruction, and the function with it.
                let stayed = stop.reason == StopReason::Trap && stop.pc & !1 == next;
                Ok((!stayed).then_some(stop))
            }
            _ if run => {
                let condition = Condition {
                    tid: Some(tid),
                    min_sp: raw[regs::SP],
                };
                self.set_temporary(next + thumb as u64, condition)?;
                if let Some(trace) = &mut self.trace {
                    trace.in_call = true;
                }
                self.resume_all();
                Ok(None)
            }
            // Older 32-bit code also returns with the address taken off
            // the stack into a register and jumped to. That looks like a
            // jump to another function, which the step-out follows, but
            // for where it lands: just after a call, with nothing of the
            // function left on the stack.
            InstructionKind::Jump if self.narrow && insn.text.starts_with("bx") => {
                let stop = self.step(tid)?;
                if stop.reason != StopReason::Trap {
                    return Ok(Some(stop));
                }
                let raw = self.raw_regs(tid)?;
                let back = raw[regs::PC] | self.in_thumb(&raw) as u64;
                let mem = ProcMem::open(self.pid, false).ok();
                let read = |addr: u64, buf: &mut [u8]| {
                    mem.as_ref()
                        .is_some_and(|mem| mem.read(addr, buf).ok() == Some(buf.len()))
                };
                let returned = raw[regs::SP] >= floor && arm32::follows_call(back, &read);
                Ok(returned.then_some(stop))
            }
            _ => {
                let stop = self.step(tid)?;
                // Anything but a finished step is worth showing.
                Ok((stop.reason != StopReason::Trap).then_some(stop))
            }
        }
    }

    fn stopped_tracee(&mut self, tid: i32) -> Result<&mut Tracee> {
        match self.threads.get_mut(&tid) {
            None => Err(Error::NoSuchProcess(tid)),
            Some(t) if !t.stopped => Err(Error::NotStopped(tid)),
            Some(t) => Ok(t),
        }
    }

    /// The register words of a stopped thread, as the kernel lays them out.
    fn raw_regs(&mut self, tid: i32) -> Result<[u64; regs::WORDS]> {
        self.stopped_tracee(tid)?;
        if self.narrow {
            // The kernel gives a 32-bit thread's registers in their own
            // layout, whoever asks.
            let mut kernel = [0u32; regs::narrow::KERNEL_WORDS];
            let mut iov = libc::iovec {
                iov_base: kernel.as_mut_ptr().cast(),
                iov_len: std::mem::size_of_val(&kernel),
            };
            ptrace(
                PTRACE_GETREGSET,
                tid,
                NT_PRSTATUS,
                &mut iov as *mut _ as usize,
            )
            .map_err(|e| Error::from_io("read registers", tid, e))?;
            if iov.iov_len != std::mem::size_of_val(&kernel) {
                return Err(Error::BadRequest(format!(
                    "thread {tid} does not have the registers of a 32-bit one"
                )));
            }
            return Ok(regs::narrow::to_raw(&kernel));
        }
        let mut raw = [0u64; regs::WORDS];
        let mut iov = libc::iovec {
            iov_base: raw.as_mut_ptr().cast(),
            iov_len: std::mem::size_of_val(&raw),
        };
        ptrace(
            PTRACE_GETREGSET,
            tid,
            NT_PRSTATUS,
            &mut iov as *mut _ as usize,
        )
        .map_err(|e| Error::from_io("read registers", tid, e))?;
        Ok(raw)
    }

    fn write_regs(&mut self, tid: i32, raw: &mut [u64; regs::WORDS]) -> Result<()> {
        self.stopped_tracee(tid)?;
        let mut kernel = regs::narrow::to_kernel(raw);
        let mut iov = if self.narrow {
            libc::iovec {
                iov_base: kernel.as_mut_ptr().cast(),
                iov_len: std::mem::size_of_val(&kernel),
            }
        } else {
            libc::iovec {
                iov_base: raw.as_mut_ptr().cast(),
                iov_len: std::mem::size_of_val(raw),
            }
        };
        ptrace(
            PTRACE_SETREGSET,
            tid,
            NT_PRSTATUS,
            &mut iov as *mut _ as usize,
        )
        .map_err(|e| Error::from_io("write registers", tid, e))?;
        Ok(())
    }

    fn regs(&mut self, tid: i32) -> Result<Registers> {
        let raw = self.raw_regs(tid)?;
        Ok(if self.narrow {
            regs::narrow::from_raw(&raw)
        } else {
            regs::from_raw(&raw)
        })
    }

    fn pc(&mut self, tid: i32) -> u64 {
        self.regs(tid).map(|r| r.pc).unwrap_or(0)
    }

    /// Executes one instruction on `tid`. An atomic sequence counts as one:
    /// it cannot be stepped through, so it is run to wherever it leaves.
    fn step(&mut self, tid: i32) -> Result<StopInfo> {
        let thumb = self.raw_regs(tid).is_ok_and(|raw| self.in_thumb(&raw));
        let planted = self
            .atomic_exits(tid)
            .and_then(|exits| self.plant(&exits, thumb));
        let request = if planted.is_some() {
            PTRACE_CONT
        } else {
            PTRACE_SINGLESTEP
        };
        let result = self.advance(tid, request);
        if let Some(planted) = planted {
            self.unplant(&planted);
        }
        // Stepped to where a call that was noted comes back to, the
        // thread never runs into the breakpoint that waits for it there.
        if !self.awaited.is_empty() {
            if let Ok(mut raw) = self.raw_regs(tid) {
                self.note_return(tid, &mut raw);
            }
        }
        result
    }

    /// Where the atomic sequence `tid` is about to enter can leave, if it
    /// is about to enter one.
    fn atomic_exits(&mut self, tid: i32) -> Option<Vec<u64>> {
        let raw = self.raw_regs(tid).ok()?;
        let pc = raw[regs::PC];
        let mut bytes = vec![0u8; disasm::ATOMIC_SEQUENCE_BYTES];
        let n = ProcMem::open(self.pid, false)
            .ok()?
            .read(pc, &mut bytes)
            .ok()?;
        if self.narrow {
            let mode = mode(self.in_thumb(&raw));
            return arm32::atomic_sequence_exits(mode, &bytes[..n], pc);
        }
        disasm::atomic_sequence_exits(Arch::NATIVE, &bytes[..n], pc)
    }

    /// Writes a trap at each address for the length of one step and
    /// returns the code they replace, or `None` if not all could be written.
    fn plant(&self, addrs: &[u64], thumb: bool) -> Option<Vec<(u64, Vec<u8>)>> {
        let mem = ProcMem::open(self.pid, true).ok()?;
        let mut planted = Vec::new();
        for &addr in addrs {
            let mut original = vec![0u8; 4];
            let seen = mem.read(addr, &mut original).unwrap_or(0);
            let trap = self.trap(thumb, &original[..seen]);
            original.truncate(trap.len());
            let written = seen >= trap.len() && mem.write(addr, trap).ok() == Some(trap.len());
            if !written {
                self.unplant(&planted);
                return None;
            }
            planted.push((addr, original));
        }
        Some(planted)
    }

    fn unplant(&self, planted: &[(u64, Vec<u8>)]) {
        if let Ok(mem) = ProcMem::open(self.pid, true) {
            for (addr, original) in planted {
                let _ = mem.write(*addr, original);
            }
        }
    }

    /// Lets `tid` go with `request`, a single-step or a continue that a
    /// trap will end, and reports where it stops.
    fn advance(&mut self, tid: i32, request: c_int) -> Result<StopInfo> {
        // A leftover interrupt or a clone notification can report before the
        // step itself does; step again until the real result shows up.
        for _ in 0..8 {
            self.sync_watchpoints(tid);
            if self.reported.is_some_and(|(of, _)| of == tid) {
                self.reported = None;
            }
            let tracee = self.stopped_tracee(tid)?;
            let signal = std::mem::take(&mut tracee.pending_signal);
            tracee.stopped = false;
            tracee.unheard = false;
            tracee.watch_hit = None;
            // Left this way, a thread does not stop on its way out of a
            // call it was in, so that call is never completed.
            tracee.syscall = None;
            ptrace(request, tid, 0, signal as usize)
                .map_err(|e| Error::from_io("single-step", tid, e))?;

            let outcome = match self.wait_for(tid, Some(Instant::now() + STEP_TIMEOUT)) {
                Some(outcome) => outcome,
                None => {
                    // Blocked in a system call: stop it and report that.
                    let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
                    match self.wait_for(tid, None) {
                        Some(Outcome::Gone(_)) | None => return Err(self.gone(tid)),
                        Some(_) => return Ok(self.stop_info(tid, StopReason::Interrupt, 0)),
                    }
                }
            };
            match outcome {
                Outcome::Gone(_) => return Err(self.gone(tid)),
                Outcome::Cloned
                | Outcome::Stop {
                    reason: StopReason::Interrupt,
                    ..
                } => continue,
                // A signal the program handles itself arrived instead of
                // the step. Step again with it: that delivers it, and the
                // step ends on the first instruction of its handler, or
                // after the next instruction if it is ignored.
                Outcome::Stop {
                    reason: StopReason::Signal,
                    signal,
                } if !self.stops_on.contains(&signal) => {
                    self.note_delivered(tid, signal);
                    continue;
                }
                Outcome::Stop { reason, signal } => return Ok(self.stop_info(tid, reason, signal)),
            }
        }
        Ok(self.stop_info(tid, StopReason::Interrupt, 0))
    }

    /// Error for a thread that died under us; reports process exit if it
    /// was the last one.
    fn gone(&mut self, tid: i32) -> Error {
        if self.threads.is_empty() {
            self.emit(Event::Exited {
                pid: self.pid,
                status: ExitStatus::Unknown,
            });
            Error::Exited
        } else {
            Error::NoSuchProcess(tid)
        }
    }

    fn detach_all(&mut self) {
        // Threads must be in a ptrace stop to be detached, and the target
        // must not be left with our traps in its code.
        let _ = self.halt();
        for (&tid, tracee) in &self.threads {
            let _ = ptrace(PTRACE_DETACH, tid, 0, tracee.pending_signal as usize);
        }
        self.threads.clear();
    }
}
