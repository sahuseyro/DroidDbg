//! End-to-end tests of the ptrace engine against a real child process.

use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use droiddbg_core::debug::Session;
use droiddbg_core::Error;
use droiddbg_proto::{Event, ExitStatus, StopReason};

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
