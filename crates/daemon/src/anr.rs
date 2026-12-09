//! Keeps Android patient with an app that a debugger has stopped.
//!
//! An app that does not answer for a few seconds is offered to its user
//! for closing, again and again, and one stopped at a breakpoint answers
//! nothing. Android lets one program at a time be asked what to do about
//! such an app first; `cmd activity monitor` is that program, and asks in
//! turn on its output. While anything is being debugged one is kept
//! running here and told to wait for the apps this debugger holds, and to
//! carry on as usual for every other.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use crate::launch::CMD;

/// How many debug sessions want it, and the monitor while there are any.
static RUNNING: Mutex<(usize, Option<Child>)> = Mutex::new((0, None));

/// Held for as long as a client has something attached.
pub struct Patience(());

impl Patience {
    pub fn start() -> Patience {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        running.0 += 1;
        if running.1.is_none() && cfg!(target_os = "android") {
            running.1 = monitor();
        }
        Patience(())
    }
}

impl Drop for Patience {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        running.0 = running.0.saturating_sub(1);
        if running.0 == 0 {
            // With its input closed the monitor ends, and Android goes
            // back to asking nobody.
            if let Some(mut child) = running.1.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn monitor() -> Option<Child> {
    let mut child = Command::new(CMD)
        .args(["activity", "monitor"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| eprintln!("droiddbgd: cannot ask Android to wait for stopped apps: {e}"))
        .ok()?;
    let (mut input, output) = (child.stdin.take()?, child.stdout.take()?);
    std::thread::spawn(move || {
        let mut heard = Heard::default();
        for line in BufReader::new(output).lines() {
            let Ok(line) = line else { break };
            if let Some(answer) = heard.answer(&line, &held_here) {
                eprintln!(
                    "droiddbgd: Android asked about {}: answered {}",
                    heard.process,
                    if answer == "w" { "wait" } else { "carry on" }
                );
                if writeln!(input, "{answer}")
                    .and_then(|_| input.flush())
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    Some(child)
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
        let mut child = Command::new("sleep")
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
        session.detach().unwrap();
        assert!(!held_here("sleep"));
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
