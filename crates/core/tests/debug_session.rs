//! End-to-end tests of the ptrace engine against a real child process.

use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use droiddbg_core::debug::Session;
use droiddbg_core::disasm::{self, Arch};
use droiddbg_core::mem::{read_memory, write_memory};
use droiddbg_core::symbols::Symbols;
use droiddbg_core::Error;
use droiddbg_proto::{
    BreakRule, Event, ExitStatus, HitRecord, InstructionKind, StopInfo, StopReason,
};

/// A child that burns CPU in user space, so single-steps always finish.
struct Target(Child);

impl Target {
    fn spawn() -> Self {
        let child = Command::new("sh")
            .args(["-c", "while :; do :; done"])
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn sh");
        // Let the shell get past exec and into its loop.
        std::thread::sleep(Duration::from_millis(100));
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

fn no_events() -> Box<dyn Fn(Event) + Send> {
    Box::new(|_| {})
}

#[test]
fn attach_inspect_step_and_detach() {
    let mut target = Target::spawn();
    let pid = target.pid();
    let session = Session::attach(pid, no_events()).expect("attach");

    let threads = session.threads().unwrap();
    assert_eq!(threads.len(), 1);
    assert_eq!(threads[0].tid, pid);
    assert!(threads[0].stopped);

    let regs = session.regs(pid).unwrap();
    assert_ne!(regs.pc, 0);
    assert_ne!(regs.sp, 0);
    assert!(regs.values.iter().any(|r| r.value == regs.pc));

    let mut pcs = vec![regs.pc];
    for _ in 0..16 {
        let stop = session.step(pid).unwrap();
        assert_eq!(stop.reason, StopReason::Trap);
        assert_eq!(stop.tid, pid);
        pcs.push(stop.pc);
    }
    pcs.dedup();
    assert!(pcs.len() > 4, "pc should advance while stepping: {pcs:x?}");

    session.cont().unwrap();
    assert!(!session.threads().unwrap()[0].stopped);
    assert!(matches!(session.regs(pid), Err(Error::NotStopped(_))));

    session.interrupt().unwrap();
    assert!(session.threads().unwrap()[0].stopped);
    session.regs(pid).unwrap();

    session.detach().unwrap();
    assert!(
        target.0.try_wait().unwrap().is_none(),
        "target must survive detach"
    );

    // Detaching released the process: a second attach works.
    Session::attach(pid, no_events())
        .expect("re-attach")
        .detach()
        .unwrap();
}

#[test]
fn reports_exit_of_running_target() {
    let mut target = Target::spawn();
    let pid = target.pid();
    let (tx, rx) = mpsc::channel();
    let session = Session::attach(pid, Box::new(move |ev| drop(tx.send(ev)))).unwrap();
    session.cont().unwrap();

    target.0.kill().unwrap();
    let event = rx.recv_timeout(Duration::from_secs(5)).expect("exit event");
    assert_eq!(
        event,
        Event::Exited {
            pid,
            status: ExitStatus::Signal(libc_sigkill())
        }
    );
    assert!(matches!(session.threads(), Err(Error::Exited)));
}

#[test]
fn stops_on_reported_signal_and_passes_it_on() {
    let mut target = Target::spawn();
    let pid = target.pid();
    let (tx, rx) = mpsc::channel();
    let session = Session::attach(pid, Box::new(move |ev| drop(tx.send(ev)))).unwrap();
    session.cont().unwrap();

    // SIGABRT is reported first, then delivered on resume, which kills the
    // shell because it has no handler for it.
    send_signal(pid, 6);
    match rx.recv_timeout(Duration::from_secs(5)).expect("stop event") {
        Event::Stopped { stop, .. } => {
            assert_eq!(stop.reason, StopReason::Signal);
            assert_eq!(stop.signal, 6);
            assert_ne!(stop.pc, 0);
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert!(session.threads().unwrap()[0].stopped);

    session.cont().unwrap();
    let event = rx.recv_timeout(Duration::from_secs(5)).expect("exit event");
    assert_eq!(
        event,
        Event::Exited {
            pid,
            status: ExitStatus::Signal(6)
        }
    );
    let _ = target.0.wait();
}

#[test]
fn step_delivers_a_handled_signal_instead_of_reporting_it() {
    let child = Command::new("sh")
        .args(["-c", "trap : USR1; while :; do :; done"])
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn sh");
    std::thread::sleep(Duration::from_millis(100));
    let target = Target(child);
    let pid = target.pid();
    let session = Session::attach(pid, no_events()).unwrap();

    // The signal waits for the stopped shell and arrives with its next step.
    send_signal(pid, 10);
    let mut delivered = Vec::new();
    for _ in 0..50 {
        let stop = session.step(pid).unwrap();
        assert_eq!(stop.reason, StopReason::Trap, "{stop:?}");
        assert_eq!(stop.signal, 0);
        delivered.extend(stop.delivered);
    }
    // The step it arrived with says so, and who sent it: the kill
    // command, a process of its own.
    assert_eq!(delivered.len(), 1, "{delivered:?}");
    assert_eq!(delivered[0].signal, 10);
    assert!(delivered[0].sender > 0 && delivered[0].sender != pid);
    session.detach().unwrap();
}

#[test]
fn a_request_for_a_dump_from_outside_is_not_passed_on() {
    let mut target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).unwrap();
    session.cont().unwrap();

    // The shell has no handler for this signal, so it would die of it.
    send_signal(pid, 35);
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
    assert!(!session.threads().unwrap()[0].stopped);
    session.interrupt().unwrap();
    session.regs(pid).unwrap();
    // Any other it has no handler for still ends it.
    session.cont().unwrap();
    send_signal(pid, 36);
    let event = rx.recv_timeout(Duration::from_secs(5)).expect("exit event");
    assert_eq!(
        event,
        Event::Exited {
            pid,
            status: ExitStatus::Signal(36)
        }
    );
    let _ = target.0.wait();
}

/// The calls reported within `wait`, in order.
fn calls_for(rx: &mpsc::Receiver<Event>, wait: Duration) -> Vec<droiddbg_proto::SyscallRecord> {
    let until = std::time::Instant::now() + wait;
    let mut all = Vec::new();
    while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(Event::Syscalls { calls, .. }) => all.extend(calls),
            Ok(other) => panic!("expected system calls, got {other:?}"),
            Err(_) => break,
        }
    }
    all
}

#[test]
fn system_calls_are_logged_with_paths_and_results() {
    // A shell that opens, reads and closes a file itself, over and over.
    let child = Command::new("sh")
        .args(["-c", "while :; do read line < /proc/version; done"])
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn sh");
    std::thread::sleep(Duration::from_millis(100));
    let target = Target(child);
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).unwrap();
    session.cont().unwrap();

    assert!(matches!(
        session.trace_syscalls(true, vec!["no_such_call".into()]),
        Err(Error::BadRequest(_))
    ));

    session.trace_syscalls(true, Vec::new()).unwrap();
    let calls = calls_for(&rx, Duration::from_millis(500));
    assert!(calls.len() > 20, "only {} calls", calls.len());
    assert!(calls.iter().all(|c| c.tid == pid));
    let opened = calls
        .iter()
        .find(|c| c.path.as_deref() == Some("/proc/version"))
        .unwrap_or_else(|| panic!("no open of the file among {calls:?}"));
    assert!(opened.name == "openat" || opened.name == "open");
    let fd = opened.ret.expect("open returns");
    assert!(fd >= 0, "{opened:?}");
    // What was opened is read, with something coming back, and closed.
    assert!(calls
        .iter()
        .any(|c| c.name == "read" && c.ret.is_some_and(|n| n > 0)));
    assert!(calls.iter().any(|c| c.name == "close" && c.ret == Some(0)));
    // Calls come in the order they were made: every open of the file is
    // followed by a read before the next one.
    let names: Vec<&str> = calls.iter().map(|c| c.name.as_str()).collect();
    let first = names.iter().position(|n| n.starts_with("open")).unwrap();
    assert!(names[first..].contains(&"read"), "{names:?}");

    // Only the calls asked for.
    session.trace_syscalls(true, vec!["close".into()]).unwrap();
    // Whatever was logged before the change has been sent by now.
    let _ = calls_for(&rx, Duration::from_millis(50));
    let closes = calls_for(&rx, Duration::from_millis(300));
    assert!(!closes.is_empty());
    assert!(closes.iter().all(|c| c.name == "close"), "{closes:?}");

    // Stopping and stepping still work while calls are logged, and the
    // target still gets its breakpoints.
    session.interrupt().unwrap();
    let _ = calls_for(&rx, Duration::from_millis(50));
    for _ in 0..200 {
        let stop = session.step(pid).unwrap();
        assert!(
            matches!(stop.reason, StopReason::Trap | StopReason::Interrupt),
            "{stop:?}"
        );
    }
    session.cont().unwrap();
    assert!(!calls_for(&rx, Duration::from_millis(300)).is_empty());

    session.trace_syscalls(false, Vec::new()).unwrap();
    let _ = calls_for(&rx, Duration::from_millis(50));
    assert!(calls_for(&rx, Duration::from_millis(200)).is_empty());
    session.detach().unwrap();
}

#[test]
fn attach_to_missing_process_fails() {
    assert!(matches!(
        Session::attach(i32::MAX, no_events()),
        Err(Error::NoSuchProcess(_))
    ));
}

fn libc_sigkill() -> i32 {
    9
}

fn send_signal(pid: i32, signal: i32) {
    let status = Command::new("kill")
        .args([format!("-{signal}"), pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// Collects the events of a session so a test can wait for the next stop.
fn events() -> (Box<dyn Fn(Event) + Send>, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel();
    (
        Box::new(move |event| {
            let _ = tx.send(event);
        }),
        rx,
    )
}

fn next_stop(rx: &mpsc::Receiver<Event>) -> StopInfo {
    match rx.recv_timeout(Duration::from_secs(10)).expect("a stop") {
        Event::Stopped { stop, .. } => stop,
        other => panic!("expected a stop, got {other:?}"),
    }
}

fn instruction(pid: i32, pc: u64) -> disasm::Decoded {
    let bytes = read_memory(pid, pc, Arch::NATIVE.max_len()).unwrap();
    disasm::decode(Arch::NATIVE, &bytes, pc)
}

/// Single-steps until the thread stands on an instruction of `kind`.
fn step_to(session: &Session, pid: i32, kind: InstructionKind) -> (u64, disasm::Decoded) {
    let mut pc = session.regs(pid).unwrap().pc;
    for _ in 0..200_000 {
        let insn = instruction(pid, pc);
        if insn.kind == kind {
            return (pc, insn);
        }
        pc = session.step(pid).unwrap().pc;
    }
    panic!("no {kind:?} instruction in 200000 steps");
}

#[test]
fn breakpoint_stops_the_target_and_hides_its_trap() {
    let target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    // The shell spins in a loop, so wherever it is now it will be again.
    let here = session.regs(pid).unwrap().pc;
    let code = read_memory(pid, here, 4).unwrap();
    for _ in 0..3 {
        session.step(pid).unwrap();
    }
    assert_eq!(session.set_breakpoint(here).unwrap(), [here]);
    // While the target is stopped the code is untouched.
    assert_eq!(read_memory(pid, here, 4).unwrap(), code);

    for _ in 0..3 {
        session.cont().unwrap();
        let stop = next_stop(&rx);
        assert_eq!(
            (stop.reason, stop.pc, stop.tid),
            (StopReason::Breakpoint, here, pid)
        );
        assert_eq!(session.regs(pid).unwrap().pc, here);
        assert_eq!(read_memory(pid, here, 4).unwrap(), code);
    }

    // Stepping off a breakpoint executes the real instruction.
    assert_eq!(session.step(pid).unwrap().reason, StopReason::Trap);

    assert!(session.remove_breakpoint(here).unwrap().is_empty());
    assert!(session.remove_breakpoint(here).is_err());

    // A breakpoint the loop never reaches: while the target runs, its trap
    // is in memory and the code it replaced is on record.
    let mut symbols = Symbols::default();
    let exit = symbols.process(pid).unwrap().find("_exit", 1, None).0[0].addr;
    let exit_code = read_memory(pid, exit, 4).unwrap();
    session.set_breakpoint(exit).unwrap();
    session.cont().unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_ne!(read_memory(pid, exit, 4).unwrap(), exit_code);
    let patches = session.patches().unwrap();
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].0, exit);
    assert!(exit_code.starts_with(&patches[0].1));
    assert!(session.remove_breakpoint(exit).unwrap().is_empty());
    assert_eq!(read_memory(pid, exit, 4).unwrap(), exit_code);
    assert_eq!(read_memory(pid, here, 4).unwrap(), code);

    // A breakpoint set on a running target takes effect at once.
    session.set_breakpoint(here).unwrap();
    assert_eq!(next_stop(&rx).pc, here);
    assert!(matches!(
        session.set_breakpoint(0x10),
        Err(Error::MemoryFault { .. })
    ));

    // Detaching leaves the code as it was.
    session.cont().unwrap();
    session.detach().unwrap();
    assert_eq!(read_memory(pid, here, 4).unwrap(), code);
}

#[test]
fn run_to_stops_once_at_the_address() {
    let target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    let here = session.regs(pid).unwrap().pc;
    session.step(pid).unwrap();
    session.run_to(here).unwrap();
    let stop = next_stop(&rx);
    assert_eq!((stop.reason, stop.pc), (StopReason::Trap, here));
    assert!(session.breakpoints().unwrap().is_empty());

    // The temporary breakpoint is gone: the target now runs freely.
    session.cont().unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn step_over_runs_a_call_to_its_return() {
    let target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    // An ordinary instruction is simply stepped.
    let (_, _) = step_to(&session, pid, InstructionKind::Other);
    assert!(session.step_over(pid).unwrap().is_some());

    let (call, insn) = step_to(&session, pid, InstructionKind::Call);
    let sp = session.regs(pid).unwrap().sp;
    let stop = match session.step_over(pid).unwrap() {
        Some(stop) => stop,
        None => next_stop(&rx),
    };
    assert_eq!(stop.reason, StopReason::Trap);
    assert_eq!(stop.pc, call + insn.len as u64);
    assert_eq!(session.regs(pid).unwrap().sp, sp);
    assert!(session.threads().unwrap().iter().all(|t| t.stopped));
}

#[test]
fn step_out_stops_in_the_caller() {
    let target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    // Step into a call, then ask to be taken back out of it.
    let (call, insn) = step_to(&session, pid, InstructionKind::Call);
    let sp = session.regs(pid).unwrap().sp;
    session.step(pid).unwrap();
    session.step_out(pid, true).unwrap();
    let stop = next_stop(&rx);
    assert_eq!(stop.reason, StopReason::Trap);
    assert_eq!(stop.pc, call + insn.len as u64);
    assert_eq!(session.regs(pid).unwrap().sp, sp);
    // The end of the way it went is kept.
    assert!(!session.followed().unwrap().is_empty());

    // Interrupting a step-out that cannot finish leaves the target stopped.
    session.step_out(pid, false).unwrap();
    session.interrupt().unwrap();
    assert!(session.threads().unwrap()[0].stopped);
}

/// A program built for the test from `source`, running, and where its
/// functions are. `None` where there is no C compiler to build it with.
fn compiled(name: &str, source: &str) -> Option<(Target, impl Fn(&str) -> u64)> {
    let dir = std::env::temp_dir().join(format!("droiddbg-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (code, program) = (dir.join("test.c"), dir.join("test"));
    std::fs::write(&code, source).unwrap();
    let built = Command::new("cc")
        .args(["-O2", "-static", "-fno-pie", "-no-pie", "-o"])
        .arg(&program)
        .arg(&code)
        .status();
    if !built.is_ok_and(|status| status.success()) {
        eprintln!("skipped: no C compiler that builds a static program");
        return None;
    }
    let names = Command::new("nm").arg(&program).output().unwrap().stdout;
    let names = String::from_utf8(names).unwrap();
    let child = Command::new(&program).stdin(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let _ = std::fs::remove_dir_all(&dir);
    let at = move |function: &str| {
        names
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let addr = u64::from_str_radix(words.next()?, 16).ok()?;
                (words.nth(1)? == function).then_some(addr)
            })
            .next()
            .unwrap_or_else(|| panic!("no function {function}"))
    };
    Some((Target(child), at))
}

#[test]
fn step_out_of_a_function_that_was_jumped_to_ends_in_the_caller_of_the_first() {
    // `outer` ends by jumping to `inner` rather than calling it, so that
    // `inner` returns straight to `main`.
    let source = "
        __attribute__((noinline)) int inner(int x) { volatile int y = x; return y + 1; }
        __attribute__((noinline)) int outer(int x) { return inner(x + 1); }
        int main(void) { volatile int sum = 0; for (;;) sum += outer(sum); }
    ";
    let Some((target, at)) = compiled("tail", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    session.run_to(at("inner")).unwrap();
    assert_eq!(next_stop(&rx).pc, at("inner"));
    session.step_out(pid, false).unwrap();
    let stop = next_stop(&rx);
    assert_eq!(stop.reason, StopReason::Trap);
    let main = at("main");
    assert!((main..main + 64).contains(&stop.pc), "{:#x}", stop.pc);
    // Told that it stands on the first instruction, it ends the same.
    session.run_to(at("inner")).unwrap();
    next_stop(&rx);
    session.step_out(pid, true).unwrap();
    let told = next_stop(&rx);
    assert_eq!((told.reason, told.pc), (StopReason::Trap, stop.pc));
    // And from a few instructions in, where it has made room for itself.
    session.run_to(at("inner")).unwrap();
    next_stop(&rx);
    session.step(pid).unwrap();
    session.step(pid).unwrap();
    session.step_out(pid, false).unwrap();
    let again = next_stop(&rx);
    assert_eq!((again.reason, again.pc), (StopReason::Trap, stop.pc));
}

#[test]
fn a_step_out_ends_though_other_threads_run_through_the_same_code() {
    // Four threads call `outer`, which calls `inner`, without end. The
    // place a step-out waits for its thread at, just after that call, is
    // passed by the other three all the time, often in the same moment.
    let source = "
        #include <pthread.h>
        __attribute__((noinline)) int inner(int x) { volatile int y = x; return y + 1; }
        __attribute__((noinline)) int outer(int x) { volatile int y = inner(x); return y + inner(y); }
        static void *run(void *arg) { volatile int sum = 0; for (;;) sum += outer(sum); return arg; }
        int main(void) {
            pthread_t thread;
            for (int i = 0; i < 3; i++) pthread_create(&thread, 0, run, 0);
            run(0);
        }
    ";
    let Some((target, at)) = compiled("threads", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let outer = at("outer");
    for round in 0..400 {
        session.run_to(outer).unwrap();
        let stop = next_stop(&rx);
        assert_eq!(stop.pc, outer, "round {round}");
        session.step_out(stop.tid, round % 2 == 0).unwrap();
        let out = next_stop(&rx);
        assert_eq!(
            (out.reason, out.tid),
            (StopReason::Trap, stop.tid),
            "round {round}"
        );
        assert!(!(outer..outer + 64).contains(&out.pc), "round {round}");
    }
}

#[test]
fn a_call_let_run_leaves_the_other_threads_going_and_the_session_answering() {
    // The main thread's call inside `outer` takes half a second. The place
    // it is waited for at, just after that call, is passed by three other
    // threads all that time.
    let source = "
        #include <pthread.h>
        #include <unistd.h>
        volatile long passes;
        __attribute__((noinline)) int inner(int x, int wait) {
            if (wait) usleep(500000);
            volatile int y = x;
            return y + 1;
        }
        __attribute__((noinline)) int outer(int x, int wait) {
            volatile int y = inner(x, wait);
            __sync_fetch_and_add(&passes, 1);
            return y + 1;
        }
        __attribute__((noinline)) void gate(void) { volatile int here = 1; (void)here; }
        static void *run(void *arg) { volatile int sum = 0; for (;;) sum += outer(sum, 0); return arg; }
        int main(void) {
            pthread_t thread;
            for (int i = 0; i < 3; i++) pthread_create(&thread, 0, run, 0);
            volatile int sum = 0;
            for (;;) { gate(); sum += outer(sum, 1); }
        }
    ";
    let Some((target, at)) = compiled("passing", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let (outer, passes) = (at("outer"), at("passes"));
    let count = || {
        let word = read_memory(pid, passes, 8).unwrap();
        u64::from_le_bytes(word.try_into().unwrap())
    };

    // Only the main thread goes through `gate`; from there into `outer`.
    session.run_to(at("gate")).unwrap();
    let main = next_stop(&rx).tid;
    assert_eq!(main, pid);
    session.step_out(main, true).unwrap();
    next_stop(&rx);
    let mut stop = session.step(main).unwrap();
    for _ in 0..40 {
        if stop.pc == outer {
            break;
        }
        stop = session.step(main).unwrap();
    }
    assert_eq!(stop.pc, outer);

    let before = count();
    let began = Instant::now();
    session.step_out(main, true).unwrap();
    // While the call sleeps the session answers, and promptly.
    let mut slowest = Duration::ZERO;
    while began.elapsed() < Duration::from_millis(300) {
        let asked = Instant::now();
        session.threads().unwrap();
        slowest = slowest.max(asked.elapsed());
        std::thread::sleep(Duration::from_millis(5));
    }
    // Blocked, it would wait out the whole sleep; a busy machine running
    // other tests may still take a while to answer.
    assert!(slowest < Duration::from_millis(250), "{slowest:?}");
    let out = next_stop(&rx);
    assert_eq!((out.reason, out.tid), (StopReason::Trap, main));
    assert!(!(outer..outer + 96).contains(&out.pc));
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
    // The others were not held up for it: they went by many times.
    let passed = count() - before;
    assert!(passed > 2000, "{passed} passes");
}

#[test]
fn registers_can_be_changed() {
    let target = Target::spawn();
    let pid = target.pid();
    let session = Session::attach(pid, no_events()).expect("attach");

    let before = session.regs(pid).unwrap();
    let scratch = &before.values[0];
    let after = session.set_reg(pid, &scratch.name, 0x1234_5678).unwrap();
    assert_eq!(after.values[0].value, 0x1234_5678);
    assert_eq!(session.regs(pid).unwrap(), after);
    // Everything else is as it was.
    assert_eq!(after.values[1..], before.values[1..]);
    // The shell was using that register: give it back what it held, or it
    // goes on to compute with a number it never had.
    let restored = session.set_reg(pid, &scratch.name, scratch.value).unwrap();
    assert_eq!(restored, before);

    // Moving the pc moves the thread: the next step starts from there.
    // A call that names where it goes, so the test knows it too.
    let (call, target) = loop {
        let (call, insn) = step_to(&session, pid, InstructionKind::Call);
        if let Some(target) = insn.target {
            break (call, target);
        }
        session.step(pid).unwrap();
    };
    // Step away, come back by setting the pc, and the call is made again.
    let away = session.step(pid).unwrap().pc;
    assert_eq!(away, target);
    let moved = session.set_reg(pid, pc_name(), call).unwrap();
    assert_eq!(moved.pc, call);
    assert_eq!(session.step(pid).unwrap().pc, target);

    assert!(matches!(
        session.set_reg(pid, "no_such_register", 0),
        Err(Error::BadRequest(_))
    ));
}

fn pc_name() -> &'static str {
    match Arch::NATIVE {
        Arch::Aarch64 => "pc",
        Arch::X86_64 => "rip",
    }
}

/// What breakpoints noted up to the next stop, and that stop.
fn hits_then_stop(rx: &mpsc::Receiver<Event>) -> (Vec<HitRecord>, StopInfo) {
    let mut noted = Vec::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(10)).expect("a stop") {
            Event::Hits { hits, .. } => noted.extend(hits),
            Event::Stopped { stop, .. } => return (noted, stop),
            other => panic!("expected a stop, got {other:?}"),
        }
    }
}

/// What breakpoints noted within `wait`.
fn hits_for(rx: &mpsc::Receiver<Event>, wait: Duration) -> Vec<HitRecord> {
    let until = Instant::now() + wait;
    let mut noted = Vec::new();
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(Event::Hits { hits, .. }) => noted.extend(hits),
            Ok(other) => panic!("expected what breakpoints noted, got {other:?}"),
            Err(_) => break,
        }
    }
    noted
}

/// A program that calls `work` without end, with a number that goes from
/// 0 to 9 and one of four names, and counts the calls itself.
const WORK: &str = "
    volatile long calls;
    __attribute__((noinline)) int work(int n, const char *name) {
        __sync_fetch_and_add(&calls, 1);
        volatile char first = name[0];
        (void)first;
        return n * 2;
    }
    static const char *names[] = {\"alpha\", \"beta\", \"gamma\", \"delta\"};
    int main(void) {
        volatile int sum = 0;
        for (int i = 0;; i = (i + 1) % 10) sum += work(i, names[i % 4]);
    }
";
const NAMES: [&str; 4] = ["alpha", "beta", "gamma", "delta"];

#[test]
fn a_breakpoint_with_a_condition_stops_only_when_it_holds() {
    let Some((target, at)) = compiled("rule", WORK) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let work = at("work");
    let rule = |condition: &str, capture: &[&str]| BreakRule {
        condition: condition.into(),
        capture: capture.iter().map(|c| c.to_string()).collect(),
        ..BreakRule::default()
    };

    // What is wrong with a rule is told when it is set, and nothing is.
    for (wrong, why) in [
        (rule("arg0 ==", &[]), "still to come"),
        (rule("str(arg1)", &[]), "comes to a text"),
        (rule("", &["nosuch"]), "not known"),
        (
            BreakRule {
                returns: true,
                ..BreakRule::default()
            },
            "logs",
        ),
    ] {
        match session.set_rule(work, wrong) {
            Err(Error::BadRequest(told)) => assert!(told.contains(why), "{told}"),
            other => panic!("{other:?}"),
        }
    }
    assert!(session.breakpoints().unwrap().is_empty());

    // Of ten calls one is stopped at, and what was asked for is noted.
    let seventh = rule("arg0 == 7", &["arg0", "str(arg1)", "arg0 * 2 + 1"]);
    let set = session.set_rule(work, seventh.clone()).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(
        (set[0].addr, &set[0].rule, set[0].hits),
        (work, &seventh, 0)
    );
    for round in 1..=3 {
        session.cont().unwrap();
        let (noted, stop) = hits_then_stop(&rx);
        assert_eq!((stop.reason, stop.pc), (StopReason::Breakpoint, work));
        assert_eq!(noted.len(), 1, "{noted:?}");
        let hit = &noted[0];
        assert_eq!(
            (hit.addr, hit.tid, hit.count, hit.ret, hit.last),
            (work, pid, round, None, false)
        );
        assert_eq!(hit.values[0].value, 7);
        assert_eq!(hit.values[1].text.as_deref(), Some("delta"));
        assert_eq!(hit.values[2].value, 15);
    }
    assert_eq!(session.breakpoint_details().unwrap()[0].hits, 3);

    // A new rule in the old one's place counts from nothing. This one
    // goes by a text the function is handed.
    let named = rule("str(arg1) contains \"amm\" && arg0 > 5", &["arg0"]);
    session.set_rule(work, named).unwrap();
    session.cont().unwrap();
    let (noted, _) = hits_then_stop(&rx);
    assert_eq!((noted[0].count, noted[0].values[0].value), (1, 6));

    // Two arrivals that count are let by, two are stopped at, and with
    // the second of those the breakpoint is gone.
    let few = BreakRule {
        skip: 2,
        limit: 2,
        ..rule("arg0 == 3", &[])
    };
    session.set_rule(work, few).unwrap();
    for (count, last) in [(3, false), (4, true)] {
        session.cont().unwrap();
        let (noted, stop) = hits_then_stop(&rx);
        assert_eq!(stop.pc, work);
        assert_eq!(noted.len(), 1, "{noted:?}");
        assert_eq!((noted[0].count, noted[0].last), (count, last));
        assert!(noted[0].values.is_empty());
    }
    assert!(session.breakpoints().unwrap().is_empty());
    session.cont().unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());

    // A condition that cannot be worked out stops nothing, and says so
    // when asked. Set while the target runs.
    session.set_rule(work, rule("[0x10] == 1", &[])).unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    let details = session.breakpoint_details().unwrap();
    assert_eq!(details[0].hits, 0);
    assert!(details[0].failed > 0);
    assert_eq!(
        details[0].failure.as_deref(),
        Some("cannot read memory at 0x10")
    );
    // The program has not suffered from any of it.
    assert!(session.remove_breakpoint(work).unwrap().is_empty());
    session.detach().unwrap();
}

#[test]
fn a_breakpoint_that_logs_notes_calls_and_what_they_return_without_stopping() {
    let Some((target, at)) = compiled("log", WORK) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let (work, main, calls) = (at("work"), at("main"), at("calls"));
    let counted = || {
        let word = read_memory(pid, calls, 8).unwrap();
        u64::from_le_bytes(word.try_into().unwrap())
    };

    let before = counted();
    let rule = BreakRule {
        log: true,
        returns: true,
        capture: vec!["arg0".into(), "str(arg1)".into(), "caller".into()],
        ..BreakRule::default()
    };
    session.set_rule(work, rule).unwrap();
    session.cont().unwrap();
    let mut noted = hits_for(&rx, Duration::from_millis(400));
    session.interrupt().unwrap();
    noted.extend(hits_for(&rx, Duration::from_millis(100)));
    let made = counted() - before;

    let calls: Vec<&HitRecord> = noted.iter().filter(|h| h.ret.is_none()).collect();
    assert!(calls.len() > 20, "only {} calls", calls.len());
    // None was missed: the program counted as many as were noted, give
    // or take the one it was in when it was stopped.
    assert!(
        (calls.len() as i64 - made as i64).abs() <= 1,
        "{} noted, {made} made",
        calls.len()
    );
    for (nth, call) in calls.iter().enumerate() {
        assert_eq!((call.addr, call.tid), (work, pid));
        assert_eq!(call.count, nth as u64 + 1);
        let n = call.values[0].value;
        assert!(n < 10, "{call:?}");
        assert_eq!(call.values[1].text.as_deref(), Some(NAMES[n as usize % 4]));
        // Called from `main`, just past the call.
        let caller = call.values[2].value;
        assert!((main..main + 256).contains(&caller), "{caller:#x}");
    }
    // Each call but the one under way has returned, with twice its
    // number, before the next was made.
    let all_but_last = &noted[..noted.len() - noted.len() % 2];
    for pair in all_but_last.chunks(2) {
        let (call, back) = (&pair[0], &pair[1]);
        assert_eq!(call.ret, None, "{pair:?}");
        assert_eq!(back.count, call.count);
        assert_eq!(back.ret, Some(call.values[0].value * 2), "{pair:?}");
        assert!(back.values.is_empty());
    }
    assert_eq!(
        session.breakpoint_details().unwrap()[0].hits,
        calls.len() as u64
    );

    // With a condition only what it holds for is noted, and without
    // `returns` no returns are.
    let even = BreakRule {
        log: true,
        condition: "arg0 % 2 == 0".into(),
        capture: vec!["arg0".into()],
        ..BreakRule::default()
    };
    session.set_rule(work, even).unwrap();
    session.cont().unwrap();
    let noted = hits_for(&rx, Duration::from_millis(300));
    assert!(noted.len() > 10);
    assert!(
        noted
            .iter()
            .all(|h| h.ret.is_none() && h.values[0].value % 2 == 0),
        "{noted:?}"
    );
    // Removed, it notes no more, and the program runs on as it did.
    session.remove_breakpoint(work).unwrap();
    let _ = hits_for(&rx, Duration::from_millis(100));
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    let then = counted();
    std::thread::sleep(Duration::from_millis(50));
    assert!(counted() > then);
    session.detach().unwrap();
}

/// A program that calls `check` without end and keeps what it was
/// given, how often its code ran, and what the call came back with.
const CHECKED: &str = "
    volatile long calls, first, second, result, fifty = 50;
    __attribute__((noinline)) int check(int n, int m) {
        __sync_fetch_and_add(&calls, 1);
        first = n;
        second = m;
        return n * 2;
    }
    int main(void) {
        for (int i = 0;; i = (i + 1) % 10) result = check(i, fifty);
    }
";

#[test]
fn a_hook_changes_what_a_call_is_given_and_what_it_returns() {
    let Some((target, at)) = compiled("hook", CHECKED) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let check = at("check");
    let word = |name: &str| {
        let bytes = read_memory(pid, at(name), 8).unwrap();
        i64::from_le_bytes(bytes.try_into().unwrap())
    };
    let hook = |set: &[&str], on_return: &[&str], return_at_once: bool| BreakRule {
        log: true,
        set: set.iter().map(|s| s.to_string()).collect(),
        on_return: on_return.iter().map(|s| s.to_string()).collect(),
        return_at_once,
        ..BreakRule::default()
    };
    // Runs the program with `rule` on `check` for a while, and stops it.
    let run_with = |rule: BreakRule| {
        session.set_rule(check, rule).unwrap();
        session.cont().unwrap();
        let mut noted = hits_for(&rx, Duration::from_millis(300));
        session.interrupt().unwrap();
        noted.extend(hits_for(&rx, Duration::from_millis(100)));
        noted
    };

    // What is wrong with a hook is told when it is set.
    for (wrong, why) in [
        (hook(&["x0 == 1"], &[], false), "sets nothing"),
        (hook(&["str(arg0) = 1"], &[], false), "cannot be set"),
        (hook(&["arg0 = str(arg1)"], &[], false), "is a text"),
        (
            BreakRule {
                log: false,
                ..hook(&[], &[], true)
            },
            "has to log",
        ),
    ] {
        match session.set_rule(check, wrong) {
            Err(Error::BadRequest(told)) => assert!(told.contains(why), "{told}"),
            other => panic!("{other:?}"),
        }
    }

    // The arguments are swapped, both worked out from what came.
    let noted = run_with(hook(&["arg0 = arg1", "arg1 = arg0"], &[], false));
    assert!(noted.len() > 10, "only {} calls", noted.len());
    assert_eq!(word("first"), 50);
    assert!((0..10).contains(&word("second")), "{}", word("second"));
    assert_eq!(word("result"), 100);

    // What it returns is changed where it returns; what is noted of the
    // return is what the function itself returned.
    let rule = BreakRule {
        returns: true,
        ..hook(&[], &["ret = ret + 1000"], false)
    };
    let noted = run_with(rule);
    let back: Vec<&HitRecord> = noted.iter().filter(|h| h.ret.is_some()).collect();
    assert!(back.len() > 10, "{noted:?}");
    assert!(back
        .iter()
        .all(|h| h.ret.unwrap() % 2 == 0 && h.ret.unwrap() < 20));
    let given = word("first");
    assert!((0..10).contains(&given));
    assert_eq!(word("second"), 50);
    let result = word("result");
    assert!(
        (1000..1020).contains(&result) && result % 2 == 0,
        "{result}"
    );

    // Returned from at once, the function never runs.
    // The process may have been stopped inside the function last time:
    // that call finishes, and is counted. No other call runs it.
    let before = word("calls");
    run_with(hook(&[], &["ret = 7"], true));
    let ran = word("calls") - before;
    assert!(ran <= 1, "{ran} calls ran the function");
    let before = word("calls");
    let noted = run_with(hook(&[], &["ret = 7"], true));
    assert!(noted.len() > 10, "only {} calls", noted.len());
    assert_eq!(word("calls"), before);
    assert_eq!(word("result"), 7);
    assert!(session.breakpoint_details().unwrap()[0].failed == 0);

    // Where it returns to, a breakpoint there is run into, not passed.
    let noted = run_with(BreakRule {
        capture: vec!["caller".into()],
        ..hook(&[], &["ret = 9"], true)
    });
    let caller = noted[0].values[0].value;
    session.set_breakpoint(caller).unwrap();
    session.cont().unwrap();
    let (_, stop) = hits_then_stop(&rx);
    assert_eq!((stop.reason, stop.pc), (StopReason::Breakpoint, caller));
    assert_eq!(session.regs(pid).unwrap().pc, caller);
    session.remove_breakpoint(caller).unwrap();
    session.cont().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    session.interrupt().unwrap();
    let _ = hits_for(&rx, Duration::from_millis(100));
    assert_eq!(word("result"), 9);
    assert_eq!(word("calls"), before);

    // Taken away, the program goes back to what it did.
    session.remove_breakpoint(check).unwrap();
    session.cont().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    session.interrupt().unwrap();
    assert!(word("calls") > before);
    let result = word("result");
    assert!((0..20).contains(&result) && result % 2 == 0, "{result}");
    assert_eq!(word("second"), 50);
    session.detach().unwrap();
}

#[test]
fn the_returns_of_calls_within_calls_are_told_apart() {
    // Every call of `fact` but the outermost comes back to the same
    // place inside `fact`, each a frame further up the stack.
    let source = "
        __attribute__((noinline)) int fact(int n) {
            if (n <= 1) return 1;
            volatile int below = fact(n - 1);
            return below * n;
        }
        int main(void) { volatile int sum = 0; for (;;) sum += fact(5); }
    ";
    let Some((target, at)) = compiled("fact", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let rule = BreakRule {
        log: true,
        returns: true,
        capture: vec!["arg0".into()],
        ..BreakRule::default()
    };
    session.set_rule(at("fact"), rule).unwrap();
    session.cont().unwrap();
    let noted = hits_for(&rx, Duration::from_millis(400));
    session.interrupt().unwrap();

    let factorial = |n: u64| (1..=n).product::<u64>();
    let mut returned = 0;
    for back in noted.iter().filter(|h| h.ret.is_some()) {
        let call = noted
            .iter()
            .find(|h| h.ret.is_none() && h.count == back.count)
            .unwrap_or_else(|| panic!("a return without its call: {back:?}"));
        let n = call.values[0].value;
        assert!((1..=5).contains(&n), "{call:?}");
        assert_eq!(back.ret, Some(factorial(n)), "fact({n})");
        returned += 1;
    }
    assert!(returned > 20, "only {returned} returns");
    // In the order they happened: five calls down, five returns up.
    let first = noted
        .iter()
        .position(|h| h.ret.is_none() && h.values[0].value == 5)
        .expect("an outermost call");
    let round: Vec<(Option<u64>, Option<u64>)> = noted[first..]
        .iter()
        .take(10)
        .map(|h| (h.values.first().map(|v| v.value), h.ret))
        .collect();
    if round.len() == 10 {
        let down = [5, 4, 3, 2, 1].map(|n| (Some(n), None));
        let up = [1, 2, 6, 24, 120].map(|r| (None, Some(r)));
        assert_eq!(round, [down, up].concat());
    }
    session.detach().unwrap();
}

#[test]
fn no_arrival_is_missed_when_threads_reach_a_logging_breakpoint_together() {
    let source = "
        #include <pthread.h>
        volatile long calls;
        __attribute__((noinline)) long work(long n) {
            __sync_fetch_and_add(&calls, 1);
            volatile long twice = n * 2;
            return twice;
        }
        static void *run(void *arg) {
            volatile long sum = 0;
            for (long i = (long)arg;; i += 4) sum += work(i);
            return arg;
        }
        int main(void) {
            pthread_t thread;
            for (long i = 1; i < 4; i++) pthread_create(&thread, 0, run, (void *)i);
            run(0);
        }
    ";
    let Some((target, at)) = compiled("together", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    let (work, calls) = (at("work"), at("calls"));
    let counted = || {
        let word = read_memory(pid, calls, 8).unwrap();
        u64::from_le_bytes(word.try_into().unwrap())
    };

    let before = counted();
    let rule = BreakRule {
        log: true,
        returns: true,
        capture: vec!["arg0".into(), "tid".into()],
        ..BreakRule::default()
    };
    session.set_rule(work, rule).unwrap();
    session.cont().unwrap();
    let mut noted = hits_for(&rx, Duration::from_millis(600));
    // The session still answers while every thread keeps arriving.
    session.interrupt().unwrap();
    noted.extend(hits_for(&rx, Duration::from_millis(100)));
    let made = counted() - before;

    let calls: Vec<&HitRecord> = noted.iter().filter(|h| h.ret.is_none()).collect();
    assert!(calls.len() > 50, "only {} calls", calls.len());
    // Each thread may be inside a call that was begun before the
    // breakpoint was set, or that has not been counted yet.
    assert!(
        (calls.len() as i64 - made as i64).abs() <= 4,
        "{} noted, {made} made",
        calls.len()
    );
    let mut threads: Vec<i32> = calls.iter().map(|h| h.tid).collect();
    threads.sort_unstable();
    threads.dedup();
    assert_eq!(threads.len(), 4, "{threads:?}");
    for (nth, call) in calls.iter().enumerate() {
        assert_eq!(call.count, nth as u64 + 1);
        assert_eq!(call.values[1].value, call.tid as u64);
    }
    // Every return is of a call of the same thread, with twice what
    // that call was handed, and no call returns twice.
    let mut seen = std::collections::HashSet::new();
    let mut returned = 0;
    for back in noted.iter().filter(|h| h.ret.is_some()) {
        let call = calls
            .iter()
            .find(|h| h.count == back.count)
            .unwrap_or_else(|| panic!("a return without its call: {back:?}"));
        assert_eq!(back.tid, call.tid);
        assert_eq!(back.ret, Some(call.values[0].value * 2), "{call:?}");
        assert!(seen.insert(back.count), "{back:?}");
        returned += 1;
    }
    assert!(
        calls.len() - returned <= 4,
        "{} calls, {returned} returns",
        calls.len()
    );
    session.detach().unwrap();
}

#[test]
fn which_signals_stop_the_target_is_chosen_and_one_can_be_dropped() {
    let mut target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    // Those that mean the program went wrong, until told otherwise.
    assert_eq!(session.signals(None).unwrap(), [4, 6, 7, 8]);
    for bad in [0, 5, 9, 19, 65] {
        assert!(matches!(
            session.signals(Some(vec![bad])),
            Err(Error::BadRequest(_))
        ));
    }
    assert_eq!(session.signals(Some(vec![15, 10, 10])).unwrap(), [10, 15]);
    assert!(matches!(session.drop_signal(), Err(Error::BadRequest(_))));
    session.cont().unwrap();

    // The shell has no handler for this one: it would end it.
    send_signal(pid, 10);
    let stop = next_stop(&rx);
    assert_eq!(
        (stop.reason, stop.signal, stop.addr),
        (StopReason::Signal, 10, None)
    );
    // Sent by the kill command, a process of its own.
    assert!(stop.sender.is_some_and(|from| from > 0 && from != pid));
    session.drop_signal().unwrap();
    assert!(matches!(session.drop_signal(), Err(Error::BadRequest(_))));
    session.cont().unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert!(target.0.try_wait().unwrap().is_none(), "the shell is gone");

    // One that no longer stops the target goes straight to the program.
    session.signals(Some(vec![15])).unwrap();
    send_signal(pid, 15);
    assert_eq!(next_stop(&rx).signal, 15);
    session.cont().unwrap();
    let event = rx.recv_timeout(Duration::from_secs(5)).expect("exit event");
    assert_eq!(
        event,
        Event::Exited {
            pid,
            status: ExitStatus::Signal(15)
        }
    );
    let _ = target.0.wait();
}

#[test]
fn a_stop_for_a_fault_says_which_address_it_was_over() {
    let source = "
        volatile int go;
        int main(void) {
            while (!go) ;
            *(volatile int *)0x1234 = 1;
            return 0;
        }
    ";
    let Some((target, at)) = compiled("fault", source) else {
        return;
    };
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");
    // Not stopped at unless asked: programs of some kinds raise it for
    // their own ends all the time.
    session.signals(Some(vec![11])).unwrap();
    write_memory(pid, at("go"), &1i32.to_le_bytes()).unwrap();
    session.cont().unwrap();
    let stop = next_stop(&rx);
    assert_eq!(
        (stop.reason, stop.signal, stop.addr, stop.sender),
        (StopReason::Signal, 11, Some(0x1234), None)
    );
    // Dropped, the thread tries the same instruction again.
    session.drop_signal().unwrap();
    session.cont().unwrap();
    let again = next_stop(&rx);
    assert_eq!(
        (again.signal, again.addr, again.pc),
        (11, Some(0x1234), stop.pc)
    );
}

// A call writes its return address to the stack only on x86; an aarch64
// call keeps it in a register.
#[cfg(target_arch = "x86_64")]
#[test]
fn watchpoint_stops_on_a_write() {
    use droiddbg_proto::{WatchAccess, Watchpoint};

    let target = Target::spawn();
    let pid = target.pid();
    let (sink, rx) = events();
    let session = Session::attach(pid, sink).expect("attach");

    // The call about to run pushes its return address just below the
    // stack pointer.
    let (call, insn) = step_to(&session, pid, InstructionKind::Call);
    let slot = session.regs(pid).unwrap().sp - 8;
    let watch = Watchpoint {
        addr: slot,
        len: 8,
        access: WatchAccess::Write,
    };
    assert_eq!(session.set_watchpoint(watch).unwrap(), [watch]);

    session.cont().unwrap();
    let stop = next_stop(&rx);
    assert_eq!(stop.reason, StopReason::Watchpoint);
    assert_eq!(stop.addr, Some(slot));
    // The write has happened: the return address is there.
    let written = read_memory(pid, slot, 8).unwrap();
    assert_eq!(
        u64::from_le_bytes(written.try_into().unwrap()),
        call + insn.len as u64
    );
    assert!(session.threads().unwrap().iter().all(|t| t.stopped));

    // A single step into a watched write reports it too.
    let _ = step_to(&session, pid, InstructionKind::Return);
    session.step(pid).unwrap();
    let (_, _) = step_to(&session, pid, InstructionKind::Call);
    let slot = session.regs(pid).unwrap().sp - 8;
    session.remove_watchpoint(watch.addr).unwrap();
    let watch = Watchpoint {
        addr: slot,
        ..watch
    };
    session.set_watchpoint(watch).unwrap();
    let stop = session.step(pid).unwrap();
    assert_eq!(stop.reason, StopReason::Watchpoint);
    assert_eq!(stop.addr, Some(slot));

    // Removed, it no longer stops anything.
    assert!(session.remove_watchpoint(slot).unwrap().is_empty());
    session.cont().unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());

    // What the debug registers cannot express is refused.
    for bad in [
        Watchpoint { len: 3, ..watch },
        Watchpoint {
            addr: slot + 1,
            ..watch
        },
    ] {
        assert!(matches!(
            session.set_watchpoint(bad),
            Err(Error::BadRequest(_))
        ));
    }
}
