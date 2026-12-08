//! Catching a process as its parent starts it, against real processes.
//!
//! A shell stands in for the process Android starts its apps from: told to
//! go, it starts two programs, one to be let go and one to be caught.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use droiddbg_core::debug::{Session, Told};
use droiddbg_core::{procfs, Error};
use droiddbg_proto::Event;

struct Parent(Child);

impl Parent {
    /// A shell that waits for a line, then runs `then`.
    fn waiting_to(then: &str) -> Self {
        let child = Command::new("sh")
            .args(["-c", &format!("read go; {then}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn sh");
        std::thread::sleep(Duration::from_millis(100));
        Parent(child)
    }

    fn pid(&self) -> i32 {
        self.0.id() as i32
    }

    fn started(&self) -> Vec<i32> {
        procfs::list_processes()
            .unwrap()
            .into_iter()
            .filter(|process| process.ppid == self.pid())
            .map(|process| process.pid)
            .collect()
    }
}

impl Drop for Parent {
    fn drop(&mut self) {
        for pid in self.started() {
            // SAFETY: a plain system call on a process this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn name(pid: i32) -> String {
    procfs::process_info(pid)
        .map(|p| p.name)
        .unwrap_or_default()
}

/// The process tracing `pid`, 0 for none.
fn tracer(pid: i32) -> i32 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap()
}

fn by_name() -> Box<dyn Fn(i32) -> Told + Send> {
    Box::new(|pid| match name(pid).as_str() {
        "sleep" => Told::Wanted,
        "cat" => Told::Other,
        _ => Told::NotYet,
    })
}

fn no_events() -> Box<dyn Fn(Event) + Send> {
    Box::new(|_| {})
}

#[test]
fn the_wanted_process_is_caught_and_the_rest_let_go() {
    let mut parent = Parent::waiting_to("cat /dev/zero >/dev/null & sleep 30 & wait");
    let mut go = parent.0.stdin.take().unwrap();
    let start = Box::new(move || {
        go.write_all(b"go\n").unwrap();
    });
    let session = Session::catch(
        parent.pid(),
        Duration::from_secs(10),
        start,
        by_name(),
        no_events(),
    )
    .expect("catch");

    let pid = session.pid();
    assert_ne!(pid, parent.pid());
    assert_eq!(name(pid), "sleep");
    let threads = session.threads().unwrap();
    assert_eq!(threads.len(), 1);
    assert!(threads[0].stopped);
    assert_ne!(session.regs(pid).unwrap().pc, 0);

    // The parent and the other one run on, traced by no one.
    assert_eq!(tracer(parent.pid()), 0);
    let others = || -> Vec<i32> {
        let caught = pid;
        parent
            .started()
            .into_iter()
            .filter(|pid| *pid != caught)
            .collect()
    };
    assert_eq!(others().len(), 1);
    assert_eq!(tracer(others()[0]), 0);
    // Let go, it becomes what it was started to be.
    let mut tries = 0;
    while name(others()[0]) != "cat" {
        tries += 1;
        assert!(tries < 100, "the other process never ran on");
        std::thread::sleep(Duration::from_millis(10));
    }

    // It is a session like any other from here on.
    let stop = session.step(pid).unwrap();
    assert_eq!(stop.tid, pid);
    session.cont().unwrap();
    assert!(!session.threads().unwrap()[0].stopped);
    session.detach().unwrap();
    assert_eq!(tracer(pid), 0);
}

#[test]
fn waiting_ends_when_nothing_wanted_is_started() {
    let mut parent = Parent::waiting_to("cat /dev/zero >/dev/null & wait");
    let mut go = parent.0.stdin.take().unwrap();
    let start = Box::new(move || {
        go.write_all(b"go\n").unwrap();
    });
    let caught = Session::catch(
        parent.pid(),
        Duration::from_millis(500),
        start,
        by_name(),
        no_events(),
    );
    assert!(matches!(caught, Err(Error::BadRequest(_))));

    // Everything is as if it had not been watched.
    assert_eq!(tracer(parent.pid()), 0);
    for pid in parent.started() {
        assert_eq!(tracer(pid), 0);
    }
    Session::attach(parent.pid(), no_events())
        .expect("attach")
        .detach()
        .unwrap();
}

#[test]
fn a_parent_that_is_not_there_cannot_be_watched() {
    let caught = Session::catch(
        i32::MAX,
        Duration::from_millis(100),
        Box::new(|| {}),
        by_name(),
        no_events(),
    );
    assert!(matches!(caught, Err(Error::NoSuchProcess(_))));
}
