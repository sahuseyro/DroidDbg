//! Catching a process at its start.
//!
//! An Android app is not started by running a program: a process that has
//! the runtime loaded and waits for the purpose, the zygote, makes a copy
//! of itself, and the copy turns into the app by taking its user id and
//! loading its code. To have the app before it runs any of that code, the
//! zygote is watched for the copies it makes, and each copy is followed
//! from one system call to the next until it can be told whether it is
//! the one wanted. That one is kept stopped where it stands; the others,
//! and the zygote, are let go.
//!
//! All of it happens on the thread that calls [`catch`], which the caught
//! process stays tied to: see [`crate::debug`].

use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, Instant};

use libc::c_int;

use crate::debug::{
    ptrace, PTRACE_CONT, PTRACE_DETACH, PTRACE_EVENT_STOP, PTRACE_GETEVENTMSG, PTRACE_INTERRUPT,
    PTRACE_O_TRACECLONE, PTRACE_O_TRACESYSGOOD, PTRACE_SEIZE, PTRACE_SYSCALL, WALL, WNOTHREAD,
};
use crate::{procfs, Error, Result};

const PTRACE_SETOPTIONS: c_int = 0x4200;
const PTRACE_LISTEN: c_int = 0x4208;
const PTRACE_O_TRACEFORK: usize = 1 << 1;
const PTRACE_O_TRACEVFORK: usize = 1 << 2;
const PTRACE_EVENT_FORK: c_int = 1;
const PTRACE_EVENT_VFORK: c_int = 2;

/// How often the watched processes are looked at for something new.
const POLL: Duration = Duration::from_micros(500);

/// What can be said of a process its parent has started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// It is the one to catch.
    Wanted,
    /// It has turned into something else and is let go.
    Other,
    /// It has not yet become anything that can be told apart.
    NotYet,
}

/// Stops of a process that end when it is told to go on, not when the
/// signal that caused them is delivered.
fn stops_the_group(signal: c_int) -> bool {
    matches!(
        signal,
        libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
    )
}

/// The signal a process stopped with `status` was about to get, which it
/// is given when it goes on, or 0. A trap is the tracing's own doing in
/// every form it takes, and is not for the process.
fn on_its_way(status: c_int) -> c_int {
    let signal = libc::WSTOPSIG(status);
    match status >> 16 {
        0 if signal & 0x7f != libc::SIGTRAP => signal,
        _ => 0,
    }
}

/// The processes being followed, and how to let each go.
struct Watch {
    parent: i32,
    /// Processes `parent` started that are not yet told apart.
    started: BTreeSet<i32>,
}

impl Watch {
    /// Lets `tid` run on its own. It has to be in a stop for that, so it
    /// is put into one and waited for; a process it started meanwhile is
    /// let go as well.
    fn let_go(&mut self, tid: i32) {
        let _ = ptrace(PTRACE_INTERRUPT, tid, 0, 0);
        let mut status = 0;
        // SAFETY: `status` is a live local.
        let waited = unsafe { libc::waitpid(tid, &mut status, WALL) };
        if waited != tid || !libc::WIFSTOPPED(status) {
            return;
        }
        let event = status >> 16;
        if event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK {
            let mut new: libc::c_ulong = 0;
            if ptrace(PTRACE_GETEVENTMSG, tid, 0, &mut new as *mut _ as usize).is_ok() {
                self.started.insert(new as i32);
            }
        }
        let _ = ptrace(PTRACE_DETACH, tid, 0, on_its_way(status) as usize);
    }

    fn let_all_go(&mut self) {
        self.let_go(self.parent);
        while let Some(tid) = self.started.pop_first() {
            self.let_go(tid);
        }
    }
}

/// Watches `parent` and returns the first process it starts that `tell`
/// wants, stopped and traced by the calling thread. `start` is run on a
/// thread of its own once `parent` is watched. See [`Session::catch`].
///
/// [`Session::catch`]: crate::debug::Session::catch
pub(crate) fn catch(
    parent: i32,
    wait: Duration,
    start: Box<dyn FnOnce() + Send>,
    tell: &dyn Fn(i32) -> Told,
) -> Result<i32> {
    // What the parent starts is traced as the parent is: asking for system
    // call stops to be marked here marks them there from the first on, so
    // that none can pass for a signal to hand to the process.
    let follow = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACESYSGOOD;
    ptrace(PTRACE_SEIZE, parent, 0, follow)
        .map_err(|e| Error::from_io("ptrace attach", parent, e))?;
    let mut watch = Watch {
        parent,
        started: BTreeSet::new(),
    };
    // Some systems keep copies ready before any app is asked for. They are
    // followed like one made now, from the stop they are put into.
    for ready in procfs::list_processes().unwrap_or_default() {
        if ready.ppid == parent
            && tell(ready.pid) == Told::NotYet
            && ptrace(PTRACE_SEIZE, ready.pid, 0, PTRACE_O_TRACESYSGOOD).is_ok()
        {
            let _ = ptrace(PTRACE_INTERRUPT, ready.pid, 0, 0);
            watch.started.insert(ready.pid);
        }
    }
    let started = thread::Builder::new().name("start".into()).spawn(start);
    if let Err(e) = started {
        watch.let_all_go();
        return Err(Error::Os {
            op: "spawn start thread",
            source: e,
        });
    }

    let deadline = Instant::now() + wait;
    loop {
        if Instant::now() > deadline {
            watch.let_all_go();
            return Err(Error::BadRequest(format!(
                "process {parent} started nothing that was wanted within {} seconds",
                wait.as_secs()
            )));
        }
        let mut status = 0;
        // SAFETY: `status` is a live local.
        let tid = unsafe { libc::waitpid(-1, &mut status, WALL | WNOTHREAD | libc::WNOHANG) };
        if tid == 0 {
            thread::sleep(POLL);
            continue;
        }
        if tid < 0 {
            // Nothing is left to wait for: the parent is gone.
            return Err(Error::NoSuchProcess(parent));
        }
        if !libc::WIFSTOPPED(status) {
            // It exited or was killed.
            watch.started.remove(&tid);
            if tid == parent {
                watch.let_all_go();
                return Err(Error::NoSuchProcess(parent));
            }
            continue;
        }
        let signal = libc::WSTOPSIG(status);
        let event = status >> 16;

        if tid == parent {
            match event {
                PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK => {
                    let mut new: libc::c_ulong = 0;
                    if ptrace(PTRACE_GETEVENTMSG, tid, 0, &mut new as *mut _ as usize).is_ok() {
                        watch.started.insert(new as i32);
                    }
                    let _ = ptrace(PTRACE_CONT, tid, 0, 0);
                }
                // Stopped by a signal that stops: it stays so until it is
                // told to continue, as it would without us.
                PTRACE_EVENT_STOP if stops_the_group(signal) => {
                    let _ = ptrace(PTRACE_LISTEN, tid, 0, 0);
                }
                PTRACE_EVENT_STOP => {
                    let _ = ptrace(PTRACE_CONT, tid, 0, 0);
                }
                _ => {
                    let _ = ptrace(PTRACE_CONT, tid, 0, on_its_way(status) as usize);
                }
            }
            continue;
        }

        // One the parent started; its first stop may come before the
        // parent's own that announces it.
        watch.started.insert(tid);
        if event == PTRACE_EVENT_STOP {
            // From here on what it starts itself is not followed.
            let _ = ptrace(PTRACE_SETOPTIONS, tid, 0, PTRACE_O_TRACESYSGOOD);
        }
        let pending = on_its_way(status);
        match tell(tid) {
            Told::Wanted => {
                watch.started.remove(&tid);
                // As a debug session traces its process.
                let options = PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD;
                let _ = ptrace(PTRACE_SETOPTIONS, tid, 0, options);
                watch.let_all_go();
                return Ok(tid);
            }
            Told::Other => {
                watch.started.remove(&tid);
                let _ = ptrace(PTRACE_DETACH, tid, 0, pending as usize);
            }
            Told::NotYet => {
                let _ = ptrace(PTRACE_SYSCALL, tid, 0, pending as usize);
            }
        }
    }
}
