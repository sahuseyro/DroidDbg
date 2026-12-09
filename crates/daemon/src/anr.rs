//! Keeps Android patient with an app that a debugger has stopped.
//!
//! An app that does not answer for a few seconds is offered to its user
//! for closing, again and again, and one stopped at a breakpoint answers
//! nothing. Android lets one program at a time be asked what to do about
//! such an app first; `cmd activity monitor` is that program, and asks in
//! turn on its output. While anything is being debugged one is kept
//! running here and told to wait for the apps this debugger holds, and to
//! carry on as usual for every other.

//!
//! Android is slow to ask. It first has the app's threads write out
//! where they are, which a stopped app does only once it runs again, so
//! the question can come well after the app was let go, even after the
//! debugger has left it. An app is therefore still waited for a while
//! after it was last held, and the monitor is kept that long too.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::android::{self, record};

/// How long after an app was last held Android is still told to wait for
/// it, and the monitor kept after the last session ended.
const GRACE: Duration = Duration::from_secs(180);

/// A running `cmd activity monitor` and what it is answered through.
struct Monitor {
    child: Child,
    input: Arc<Mutex<ChildStdin>>,
}

impl Monitor {
    fn runs(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Ends it. It is asked to leave first: started through another
    /// program, it is not the process that would be killed here.
    fn end(mut self) {
        if let Ok(mut input) = self.input.lock() {
            let _ = writeln!(input, "q").and_then(|_| input.flush());
        }
        std::thread::sleep(Duration::from_millis(300));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Running {
    /// How many clients have something attached.
    wanted: usize,
    monitor: Option<Monitor>,
    /// Set while a monitor is being started, which is done aside: finding
    /// how Android's tools run on this device can take a while.
    starting: bool,
    /// When one was last started.
    tried: Option<Instant>,
    /// Counts the times `wanted` left or came back to nothing, so that a
    /// monitor due to be ended can tell it has been wanted since.
    turn: u64,
}

static RUNNING: Mutex<Running> = Mutex::new(Running {
    wanted: 0,
    monitor: None,
    starting: false,
    tried: None,
    turn: 0,
});

/// How long after a monitor was started another may be.
const AGAIN: Duration = Duration::from_secs(30);

/// Sees that a monitor runs, starting one where there is none or the one
/// there was has ended.
fn ensure(running: &mut Running) {
    if running.starting || !cfg!(target_os = "android") {
        return;
    }
    if running.monitor.as_mut().is_some_and(Monitor::runs) {
        return;
    }
    // One that ends as soon as it is started is not started over and over.
    if running.tried.is_some_and(|at| at.elapsed() < AGAIN) {
        return;
    }
    if let Some(ended) = running.monitor.take() {
        record("the monitor had ended; starting another".into());
        std::thread::spawn(move || ended.end());
    }
    running.tried = Some(Instant::now());
    running.starting = true;
    std::thread::spawn(|| {
        let started = monitor();
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        running.starting = false;
        running.monitor = started;
    });
}

/// The apps held of late, by the name Android knows each process by, and
/// when each was last seen held.
static HELD: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

/// Held for as long as a client has something attached.
pub struct Patience(());

impl Patience {
    pub fn start() -> Patience {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        running.wanted += 1;
        running.turn += 1;
        ensure(&mut running);
        Patience(())
    }
}

impl Drop for Patience {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        running.wanted = running.wanted.saturating_sub(1);
        if running.wanted > 0 || running.monitor.is_none() {
            return;
        }
        running.turn += 1;
        let turn = running.turn;
        std::thread::spawn(move || {
            std::thread::sleep(GRACE);
            let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
            if running.wanted == 0 && running.turn == turn {
                // Without a monitor Android goes back to asking nobody.
                if let Some(monitor) = running.monitor.take() {
                    record("nothing has been held for a while: ending the monitor".into());
                    monitor.end();
                }
            }
        });
    }
}

/// The name Android knows process `pid` by.
fn name_of(pid: i32) -> Option<String> {
    let called = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let called = called.split(|b| *b == 0).next()?;
    (!called.is_empty()).then(|| String::from_utf8_lossy(called).into_owned())
}

/// Notes that the processes `pids` have a session on them right now, and
/// sees that the monitor still runs if there are any.
pub fn holding(pids: impl Iterator<Item = i32>) {
    let mut any = false;
    for name in pids.filter_map(name_of) {
        note(&name);
        any = true;
    }
    if any {
        ensure(&mut RUNNING.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

fn note(name: &str) {
    let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    held.retain(|(known, since)| known != name && since.elapsed() < GRACE);
    held.push((name.to_string(), Instant::now()));
}

/// Whether Android should go on waiting for the app called `name`: it is
/// held now, or was a short while ago.
fn waited_for(name: &str) -> bool {
    if held_here(name) {
        note(name);
        return true;
    }
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    held.iter()
        .any(|(known, since)| known == name && since.elapsed() < GRACE)
}

/// What the daemon has noted of late, oldest first, and how things stand
/// now: for finding out why an app was offered for closing after all, or
/// what became of a session.
pub fn report() -> Vec<String> {
    let mut lines = android::recorded();
    let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    let wanted = running.wanted;
    let starting = running.starting;
    lines.push(match &mut running.monitor {
        None if !cfg!(target_os = "android") => "now: this is not Android, nothing is asked".into(),
        None if starting => "now: the monitor is being started".into(),
        None => format!("now: no monitor is running; {wanted} clients have something attached"),
        Some(monitor) => match monitor.child.try_wait() {
            Ok(None) => format!(
                "now: the monitor runs as process {}; {wanted} clients have something attached",
                monitor.child.id()
            ),
            Ok(Some(status)) => format!("now: the monitor has ended, {status}"),
            Err(e) => format!("now: the monitor cannot be asked after: {e}"),
        },
    });
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    for (name, since) in held.iter() {
        lines.push(format!(
            "waited for: {name}, last held {} s ago",
            since.elapsed().as_secs()
        ));
    }
    lines
}

fn monitor() -> Option<Monitor> {
    let mut child = match android::way()
        .command(&["activity", "monitor"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            record(format!("the monitor could not be started: {e}"));
            return None;
        }
    };
    record(format!("started the monitor as process {}", child.id()));
    let (input, output) = (child.stdin.take()?, child.stdout.take()?);
    let input = Arc::new(Mutex::new(input));
    let answers = Arc::clone(&input);
    if let Some(errors) = child.stderr.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(errors).lines().map_while(Result::ok) {
                record(format!("the monitor complained: {line}"));
            }
        });
    }
    std::thread::spawn(move || {
        let mut heard = Heard::default();
        for line in BufReader::new(output).lines() {
            let Ok(line) = line else { break };
            // What it says of an app's processor time is long, and of no
            // use here; the rest is what it reports and what it asks.
            let said = line.trim();
            if ["**", "processName:", "Waiting", "Monitoring", "annotation:"]
                .iter()
                .any(|start| said.starts_with(start))
            {
                record(format!("Android: {said}"));
            }
            if let Some(answer) = heard.answer(&line, &waited_for) {
                record(format!(
                    "Android asked about {}: answered {}",
                    heard.process,
                    if answer == "w" { "wait" } else { "carry on" }
                ));
                let mut input = answers.lock().unwrap_or_else(|e| e.into_inner());
                if writeln!(input, "{answer}")
                    .and_then(|_| input.flush())
                    .is_err()
                {
                    record("the answer could not be given: the monitor is gone".into());
                    break;
                }
            }
        }
        record("the monitor's output has ended".into());
    });
    Some(Monitor { child, input })
}

/// Whether a process called `name` is stopped and started by this one.
fn held_here(name: &str) -> bool {
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return false;
    };
    processes.flatten().any(|entry| {
        let dir = entry.path();
        let called = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        let called = called.split(|b| *b == 0).next().unwrap_or_default();
        called == name.as_bytes()
            && std::fs::read_to_string(dir.join("status")).is_ok_and(|status| {
                status
                    .lines()
                    .filter_map(|line| line.strip_prefix("TracerPid:"))
                    .any(|tracer| is_thread_here(tracer.trim()))
            })
    })
}

/// Whether `tid` is a thread of this process. What the kernel names as a
/// process's tracer is the one thread that attached to it, and each debug
/// session has a thread of its own for that.
fn is_thread_here(tid: &str) -> bool {
    tid != "0"
        && tid.bytes().all(|b| b.is_ascii_digit())
        && std::path::Path::new("/proc/self/task").join(tid).exists()
}

/// What the monitor has said since it last wanted an answer.
#[derive(Default)]
struct Heard {
    /// Set when it reported an app that does not answer.
    unanswering: bool,
    asked: bool,
    process: String,
}

impl Heard {
    /// The answer to give once `line` ends a question, if it does.
    fn answer(&mut self, line: &str, held: &dyn Fn(&str) -> bool) -> Option<&'static str> {
        let line = line.trim();
        if let Some(what) = line.strip_prefix("** ERROR:") {
            // An early notice comes before the report proper, and can
            // only be answered with carry on or kill.
            self.asked = true;
            self.unanswering = what.contains("NOT RESPONDING") && !what.contains("EARLY");
            self.process.clear();
        } else if let Some(name) = line.strip_prefix("processName:") {
            self.process = name.trim().to_string();
        } else if line.starts_with("(q)uit") && std::mem::take(&mut self.asked) {
            // Wait, for what is held here; for anything else, what
            // Android would have done unasked.
            return Some(if self.unanswering && held(&self.process) {
                "w"
            } else {
                "c"
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_a_session_is_attached_to_counts_as_held() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!held_here("sleep"));
        let session =
            droiddbg_core::debug::Session::attach(child.id() as i32, Box::new(|_| {})).unwrap();
        assert!(held_here("sleep"));
        assert!(!held_here("no-such-program"));
        assert!(!waited_for("no-such-program"));
        holding([child.id() as i32].into_iter());
        session.detach().unwrap();
        // Let go, it is still waited for: Android may only now ask.
        assert!(!held_here("sleep"));
        assert!(waited_for("sleep"));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn only_an_app_held_here_is_waited_for() {
        let said = "\
Monitoring activity manager...  available commands:
(q)uit: finish monitoring
** Activity starting: com.example.game
** ERROR: EARLY PROCESS NOT RESPONDING
processName: com.example.game
annotation: Input dispatching timed out
Waiting after early ANR...  available commands:
(c)ontinue: standard ANR processing
(k)ill: immediately kill app
(q)uit: finish monitoring
** ERROR: PROCESS NOT RESPONDING
processName: com.example.game
processStats:
Load: 1.0 / 1.0 / 1.0
Waiting after ANR...  available commands:
(c)ontinue: show ANR dialog
(k)ill: immediately kill app
(w)ait: wait some more
(q)uit: finish monitoring
** ERROR: PROCESS NOT RESPONDING
processName: com.example.other
Waiting after ANR...  available commands:
(c)ontinue: show ANR dialog
(k)ill: immediately kill app
(w)ait: wait some more
(q)uit: finish monitoring
** ERROR: PROCESS CRASHED
processName: com.example.game
Waiting after crash...  available commands:
(c)ontinue: show crash dialog
(k)ill: immediately kill app
(q)uit: finish monitoring
";
        let mut heard = Heard::default();
        let held = |name: &str| name == "com.example.game";
        let answers: Vec<_> = said
            .lines()
            .filter_map(|line| heard.answer(line, &held))
            .collect();
        assert_eq!(answers, ["c", "w", "c", "c"]);
    }
}
