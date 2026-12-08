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

use std::collections::BTreeMap;
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use droiddbg_proto::{Event, ExitStatus, Registers, StopInfo, StopReason, ThreadInfo};
use libc::{c_int, c_long, pid_t};

use crate::{procfs, regs, Error, Result};

// Kernel ABI constants, defined here because the libc crate does not export
// all of them for every target we build for.
const PTRACE_CONT: c_int = 7;
const PTRACE_SINGLESTEP: c_int = 9;
const PTRACE_DETACH: c_int = 17;
const PTRACE_GETEVENTMSG: c_int = 0x4201;
const PTRACE_GETREGSET: c_int = 0x4204;
const PTRACE_SEIZE: c_int = 0x4206;
const PTRACE_INTERRUPT: c_int = 0x4207;
const PTRACE_O_TRACECLONE: usize = 1 << 3;
const PTRACE_EVENT_CLONE: c_int = 3;
const PTRACE_EVENT_STOP: c_int = 128;
const NT_PRSTATUS: usize = 1;
const WALL: c_int = 0x4000_0000;
/// Only wait for tracees of the calling thread, so sessions never steal
/// each other's events.
const WNOTHREAD: c_int = 0x2000_0000;

/// How often a running target is polled for events.
const POLL_RUNNING: Duration = Duration::from_millis(10);
/// How often a fully stopped target is checked for having been killed.
const POLL_STOPPED: Duration = Duration::from_millis(250);
/// A single-step that has not finished by then is sitting in a blocking
/// system call and gets interrupted.
const STEP_TIMEOUT: Duration = Duration::from_secs(2);

/// Signals that stop the target and are reported to the user. Everything
/// else is passed straight through: Android runtimes use SIGSEGV and the
/// real-time signals internally, and stopping on them would be noise.
const REPORTED_SIGNALS: &[c_int] = &[libc::SIGILL, libc::SIGABRT, libc::SIGBUS, libc::SIGFPE];

pub type EventSink = Box<dyn Fn(Event) + Send>;

fn ptrace(request: c_int, tid: pid_t, addr: usize, data: usize) -> io::Result<c_long> {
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
    Interrupt(Reply<()>),
    Continue(Reply<()>),
    Step(i32, Reply<StopInfo>),
    Detach(Reply<()>),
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
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name(format!("dbg-{pid}"))
            .spawn(move || {
                let mut engine = Engine {
                    pid,
                    threads: BTreeMap::new(),
                    sink,
                };
                let attached = engine.attach_all();
                let ok = attached.is_ok();
                let _ = ready_tx.send(attached);
                if ok {
                    engine.run(rx);
                }
            })
            .map_err(|e| Error::Os {
                op: "spawn debug thread",
                source: e,
            })?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Session {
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
}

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

#[derive(PartialEq)]
enum Flow {
    Run,
    Finished,
}

struct Engine {
    pid: i32,
    threads: BTreeMap<i32, Tracee>,
    sink: EventSink,
}

impl Engine {
    fn attach_all(&mut self) -> Result<()> {
        // Threads can be created while we attach; rescan until a pass finds
        // nothing new.
        loop {
            let mut added = false;
            for tid in procfs::thread_ids(self.pid)? {
                if self.threads.contains_key(&tid) {
                    continue;
                }
                match ptrace(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACECLONE) {
                    Ok(_) => {
                        self.threads.insert(
                            tid,
                            Tracee {
                                stopped: false,
                                pending_signal: 0,
                            },
                        );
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
            let timeout = if running { POLL_RUNNING } else { POLL_STOPPED };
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
            if self.pump() == Flow::Finished {
                return;
            }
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
            Cmd::Interrupt(reply) => {
                let result = self.stop_all();
                let finished = self.threads.is_empty();
                let _ = reply.send(result);
                if finished {
                    return Flow::Finished;
                }
            }
            Cmd::Continue(reply) => {
                self.resume_all();
                let _ = reply.send(Ok(()));
            }
            Cmd::Step(tid, reply) => {
                let result = self.step(tid);
                let finished = self.threads.is_empty();
                let _ = reply.send(result);
                if finished {
                    return Flow::Finished;
                }
            }
            Cmd::Detach(reply) => {
                self.detach_all();
                let _ = reply.send(Ok(()));
                return Flow::Finished;
            }
        }
        Flow::Run
    }

    /// Collects pending events from a running target without blocking.
    fn pump(&mut self) -> Flow {
        loop {
            let mut status = 0;
            // SAFETY: `status` is a valid out pointer.
            let tid = unsafe { libc::waitpid(-1, &mut status, WALL | WNOTHREAD | libc::WNOHANG) };
            if tid <= 0 {
                return Flow::Run;
            }
            match self.record(tid, status) {
                Outcome::Gone(exit) => {
                    if self.threads.is_empty() {
                        (self.sink)(Event::Exited {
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
                } if !REPORTED_SIGNALS.contains(&signal) => self.resume(tid),
                Outcome::Stop { reason, signal } => {
                    let _ = self.stop_all();
                    if self.threads.is_empty() {
                        (self.sink)(Event::Exited {
                            pid: self.pid,
                            status: ExitStatus::Unknown,
                        });
                        return Flow::Finished;
                    }
                    let stop = StopInfo {
                        tid,
                        reason,
                        signal,
                        pc: self.pc(tid),
                    };
                    (self.sink)(Event::Stopped {
                        pid: self.pid,
                        stop,
                    });
                    return Flow::Run;
                }
            }
        }
    }

    /// Updates thread state from a wait status.
    fn record(&mut self, tid: i32, status: c_int) -> Outcome {
        if libc::WIFEXITED(status) {
            self.threads.remove(&tid);
            return Outcome::Gone(ExitStatus::Code(libc::WEXITSTATUS(status)));
        }
        if libc::WIFSIGNALED(status) {
            self.threads.remove(&tid);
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
        let tracee = self.threads.entry(tid).or_insert(Tracee {
            stopped: true,
            pending_signal: 0,
        });
        tracee.stopped = true;

        match event {
            PTRACE_EVENT_CLONE => {
                let mut new_tid: libc::c_ulong = 0;
                if ptrace(PTRACE_GETEVENTMSG, tid, 0, &mut new_tid as *mut _ as usize).is_ok() {
                    self.threads.entry(new_tid as i32).or_insert(Tracee {
                        stopped: false,
                        pending_signal: 0,
                    });
                }
                Outcome::Cloned
            }
            // PTRACE_INTERRUPT, a new thread's first stop, or a group stop.
            PTRACE_EVENT_STOP => Outcome::Stop {
                reason: StopReason::Interrupt,
                signal: 0,
            },
            0 if signal == libc::SIGTRAP => Outcome::Stop {
                reason: StopReason::Trap,
                signal: 0,
            },
            0 => {
                tracee.pending_signal = signal;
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
                self.threads.remove(&tid);
                return Some(Outcome::Gone(ExitStatus::Unknown));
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
            for tid in running {
                // A thread that is already gone is reaped by the wait below.
                let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
                self.wait_for(tid, None);
            }
        }
        if self.threads.is_empty() {
            return Err(Error::Exited);
        }
        Ok(())
    }

    fn resume(&mut self, tid: i32) {
        if let Some(t) = self.threads.get_mut(&tid) {
            let signal = std::mem::take(&mut t.pending_signal);
            t.stopped = false;
            // ESRCH here means the thread died; its exit is reaped by pump().
            let _ = ptrace(PTRACE_CONT, tid, 0, signal as usize);
        }
    }

    fn resume_all(&mut self) {
        let stopped: Vec<i32> = self
            .threads
            .iter()
            .filter(|(_, t)| t.stopped)
            .map(|(&tid, _)| tid)
            .collect();
        for tid in stopped {
            self.resume(tid);
        }
    }

    fn stopped_tracee(&mut self, tid: i32) -> Result<&mut Tracee> {
        match self.threads.get_mut(&tid) {
            None => Err(Error::NoSuchProcess(tid)),
            Some(t) if !t.stopped => Err(Error::NotStopped(tid)),
            Some(t) => Ok(t),
        }
    }

    fn regs(&mut self, tid: i32) -> Result<Registers> {
        self.stopped_tracee(tid)?;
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
        Ok(regs::from_raw(&raw[..iov.iov_len / 8]))
    }

    fn pc(&mut self, tid: i32) -> u64 {
        self.regs(tid).map(|r| r.pc).unwrap_or(0)
    }

    fn step(&mut self, tid: i32) -> Result<StopInfo> {
        // A leftover interrupt or a clone notification can report before the
        // step itself does; step again until the real result shows up.
        for _ in 0..8 {
            let tracee = self.stopped_tracee(tid)?;
            let signal = std::mem::take(&mut tracee.pending_signal);
            tracee.stopped = false;
            ptrace(PTRACE_SINGLESTEP, tid, 0, signal as usize)
                .map_err(|e| Error::from_io("single-step", tid, e))?;

            let outcome = match self.wait_for(tid, Some(Instant::now() + STEP_TIMEOUT)) {
                Some(outcome) => outcome,
                None => {
                    // Blocked in a system call: stop it and report that.
                    let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
                    match self.wait_for(tid, None) {
                        Some(Outcome::Gone(_)) | None => return Err(self.gone(tid)),
                        Some(_) => {
                            let pc = self.pc(tid);
                            return Ok(StopInfo {
                                tid,
                                reason: StopReason::Interrupt,
                                signal: 0,
                                pc,
                            });
                        }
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
                Outcome::Stop { reason, signal } => {
                    return Ok(StopInfo {
                        tid,
                        reason,
                        signal,
                        pc: self.pc(tid),
                    })
                }
            }
        }
        Ok(StopInfo {
            tid,
            reason: StopReason::Interrupt,
            signal: 0,
            pc: self.pc(tid),
        })
    }

    /// Error for a thread that died under us; reports process exit if it
    /// was the last one.
    fn gone(&mut self, tid: i32) -> Error {
        if self.threads.is_empty() {
            (self.sink)(Event::Exited {
                pid: self.pid,
                status: ExitStatus::Unknown,
            });
            Error::Exited
        } else {
            Error::NoSuchProcess(tid)
        }
    }

    fn detach_all(&mut self) {
        // Threads must be in a ptrace stop to be detached.
        let _ = self.stop_all();
        for (&tid, tracee) in &self.threads {
            let _ = ptrace(PTRACE_DETACH, tid, 0, tracee.pending_signal as usize);
        }
        self.threads.clear();
    }
}
