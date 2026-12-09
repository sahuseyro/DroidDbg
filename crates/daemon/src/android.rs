//! Running Android's own tools from the daemon, and a record of what
//! came of it.
//!
//! `cmd` talks to the system's services. Run by the daemon itself it does
//! not reach them on every device: the daemon is root, but where it was
//! started from an app it can be left in surroundings that the services
//! do not answer to. So the first time a tool is needed the ways of
//! running it are tried in turn, and the first that gets an answer is
//! kept. What was tried is written down, for `diagnostics` to show.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CMD: &str = "/system/bin/cmd";

/// How long one way of running `cmd` is given to answer.
const PATIENCE: Duration = Duration::from_secs(4);

/// How long a finding that no way works is believed before trying again.
const RETRY: Duration = Duration::from_secs(60);

/// One way of running `cmd`: by itself, or handed to another program
/// that runs it somewhere the system's services can be reached from.
#[derive(Debug, Clone, PartialEq)]
pub struct Way {
    /// What is run; `cmd` itself when there is nothing before it.
    program: String,
    before: Vec<String>,
    /// Whether the program takes the command as one text, as `su -c`.
    joined: bool,
}

impl Way {
    fn direct() -> Way {
        Way {
            program: CMD.into(),
            before: Vec::new(),
            joined: false,
        }
    }

    fn through(program: &str, before: &[&str], joined: bool) -> Way {
        Way {
            program: program.into(),
            before: before.iter().map(|word| word.to_string()).collect(),
            joined,
        }
    }

    /// `cmd` with `args`, run this way.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.before);
        if self.joined {
            let mut line = String::from(CMD);
            for arg in args {
                line.push(' ');
                line.push_str(&quoted(arg));
            }
            command.arg(line);
        } else {
            if self.program != CMD {
                command.arg(CMD);
            }
            command.args(args);
        }
        command
    }

    fn name(&self) -> String {
        if self.program == CMD {
            return "cmd by itself".into();
        }
        format!("{} {}", self.program, self.before.join(" "))
    }
}

/// `word` as a shell takes it for one word, whatever is in it.
fn quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-/:=,@".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The ways to try, most ordinary first.
fn ways() -> Vec<Way> {
    let mut ways = vec![Way::direct()];
    let path = std::env::var("PATH").unwrap_or_default();
    let su = path
        .split(':')
        .map(|dir| format!("{dir}/su"))
        .chain(
            [
                "/system/bin/su",
                "/system/xbin/su",
                "/sbin/su",
                "/debug_ramdisk/su",
                "/data/adb/ksu/bin/su",
                "/data/adb/ap/bin/su",
            ]
            .map(String::from),
        )
        .find(|su| std::path::Path::new(su).exists());
    if let Some(su) = su {
        // A fresh root shell from the root manager, as a person gets one;
        // then one that sees the files the whole system sees.
        ways.push(Way::through(&su, &["-c"], true));
        ways.push(Way::through(&su, &["-M", "-c"], true));
    }
    ways.push(Way::through(
        "/system/bin/nsenter",
        &["-t", "1", "-m", "--"],
        false,
    ));
    for context in ["u:r:su:s0", "u:r:magisk:s0", "u:r:shell:s0"] {
        ways.push(Way::through("/system/bin/runcon", &[context], false));
    }
    ways
}

/// What a finished or abandoned run gave.
struct Ran {
    ok: bool,
    out: String,
    err: String,
}

/// Runs `command` with nothing to read, for at most `limit`.
fn run_for(mut command: Command, limit: Duration) -> Result<Ran, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    // Read as it goes, so that a long answer does not fill the pipe and
    // hold up the program that writes it.
    fn reading(from: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(mut from) = from {
                let _ = from.read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        })
    }
    let (out, err) = (reading(child.stdout.take()), reading(child.stderr.take()));
    let until = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    match status {
        Some(status) => Ok(Ran {
            ok: status.success(),
            out: out.join().unwrap_or_default(),
            err: err.join().unwrap_or_default(),
        }),
        // What it was reading is not waited for: something it started may
        // still hold that open.
        None => Err(format!("no answer within {} seconds", limit.as_secs())),
    }
}

struct Found {
    way: Option<Way>,
    at: Option<Instant>,
}

static FOUND: Mutex<Found> = Mutex::new(Found {
    way: None,
    at: None,
});

/// Whether `way` gets an answer out of the system: it is asked which
/// user is in front, which every Android answers with a number.
fn works(way: &Way) -> Result<(), String> {
    let ran = run_for(way.command(&["activity", "get-current-user"]), PATIENCE)?;
    let answer = ran.out.trim();
    if ran.ok && !answer.is_empty() && answer.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    let said = if ran.err.trim().is_empty() {
        answer
    } else {
        ran.err.trim()
    };
    Err(said.lines().next().unwrap_or("no answer").to_string())
}

/// The way to run `cmd` on this device. Where none was found to work it
/// is run by itself, and the search is made again after a while.
pub fn way() -> Way {
    let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(way) = &found.way {
        return way.clone();
    }
    if found.at.is_some_and(|at| at.elapsed() < RETRY) || !cfg!(target_os = "android") {
        return Way::direct();
    }
    found.at = Some(Instant::now());
    let ways = ways();
    if !ways.iter().any(|way| way.program.ends_with("/su")) {
        record("no su program was found to run cmd through".into());
    }
    for way in ways {
        match works(&way) {
            Ok(()) => {
                record(format!("Android's services answer to {}", way.name()));
                found.way = Some(way.clone());
                return way;
            }
            Err(why) => {
                record(format!(
                    "{} does not reach Android's services: {why}",
                    way.name()
                ));
                if way == Way::direct() {
                    record(surroundings());
                }
            }
        }
    }
    record("no way to reach Android's services was found".into());
    Way::direct()
}

/// What the daemon runs as, for telling why the services are out of reach.
fn surroundings() -> String {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let link = |path: &str| {
        std::fs::read_link(path)
            .map(|to| to.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    // SAFETY: getuid cannot fail and touches no memory.
    let uid = unsafe { libc::getuid() };
    format!(
        "the daemon runs as uid {uid}, context {}, files as {} (the system's: {})",
        read("/proc/self/attr/current").trim_end_matches(['\0', '\n']),
        link("/proc/self/ns/mnt"),
        link("/proc/1/ns/mnt"),
    )
}

/// Runs `cmd` with `args` and gives what it printed.
pub fn run(args: &[&str]) -> Result<String, String> {
    let ran = run_for(way().command(args), Duration::from_secs(20))
        .map_err(|e| format!("cannot run cmd {}: {e}", args.join(" ")))?;
    Ok(ran.out)
}

/// What the daemon has noted about its own doings, for `diagnostics`.
static RECORD: Mutex<Record> = Mutex::new(Record {
    lines: VecDeque::new(),
    started: false,
});

struct Record {
    lines: VecDeque<String>,
    /// Whether this daemon has written to the file yet.
    started: bool,
}

/// What each daemon writes to the file before its first note.
const STARTED: &str = "---- a daemon started";

/// How many lines of that are kept in memory.
const RECORD_LINES: usize = 120;

/// Where the same lines are kept across a restart of the daemon, which
/// is what a client that reconnects to find out what went wrong meets.
const RECORD_FILE: &str = "/data/local/tmp/droiddbgd-record.txt";

/// The most that file may grow to before it is started afresh.
const RECORD_FILE_BYTES: u64 = 48 * 1024;

/// Notes `what`, with the time.
pub fn record(what: String) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (hours, minutes, seconds) = (now / 3600 % 24, now / 60 % 60, now % 60);
    eprintln!("droiddbgd: {what}");
    let line = format!("{hours:02}:{minutes:02}:{seconds:02} UTC  {what}");
    let mut kept = RECORD.lock().unwrap_or_else(|e| e.into_inner());
    if cfg!(target_os = "android") {
        let grown = std::fs::metadata(RECORD_FILE).is_ok_and(|file| file.len() > RECORD_FILE_BYTES);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(!grown)
            .truncate(grown)
            .open(RECORD_FILE);
        if let Ok(mut file) = file {
            if !kept.started {
                let _ = writeln!(file, "{STARTED} as process {}", std::process::id());
            }
            let _ = writeln!(file, "{line}");
        }
    }
    kept.started = true;
    if kept.lines.len() == RECORD_LINES {
        kept.lines.pop_front();
    }
    kept.lines.push_back(line);
}

/// How many notes of earlier daemons are shown.
const EARLIER_LINES: usize = 40;

/// The notes, oldest first. The last of those an earlier daemon left come
/// first, set apart: a client that had to reconnect asks a new daemon
/// what became of the old one's sessions.
pub fn recorded() -> Vec<String> {
    let kept = RECORD.lock().unwrap_or_else(|e| e.into_inner());
    let mut lines = Vec::new();
    let earlier = if cfg!(target_os = "android") {
        std::fs::read_to_string(RECORD_FILE).unwrap_or_default()
    } else {
        String::new()
    };
    lines.extend(earlier_notes(&earlier, kept.started));
    lines.extend(kept.lines.iter().cloned());
    lines
}

/// Out of what the file of notes holds, the last of what daemons before
/// this one wrote. This one's own begin at the last line that says a
/// daemon started, once it has `started` to write.
fn earlier_notes(file: &str, started: bool) -> Vec<String> {
    let all: Vec<&str> = file.lines().collect();
    let own = if started {
        all.iter()
            .rposition(|line| line.starts_with(STARTED))
            .unwrap_or(0)
    } else {
        all.len()
    };
    let before = &all[..own];
    if before.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["(left by an earlier daemon, which has ended)".to_string()];
    let shown = &before[before.len().saturating_sub(EARLIER_LINES)..];
    lines.extend(shown.iter().map(|line| line.to_string()));
    lines.push("(by this daemon)".to_string());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_handed_on_as_the_program_before_it_wants() {
        let args = |command: Command| -> Vec<String> {
            std::iter::once(command.get_program())
                .chain(command.get_args())
                .map(|word| word.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(
            args(Way::direct().command(&["activity", "monitor"])),
            ["/system/bin/cmd", "activity", "monitor"]
        );
        let su = Way::through("/sbin/su", &["-M", "-c"], true);
        assert_eq!(
            args(su.command(&["activity", "start", "-n", "a.b/.Main$1 x"])),
            [
                "/sbin/su",
                "-M",
                "-c",
                "/system/bin/cmd activity start -n 'a.b/.Main$1 x'"
            ]
        );
        let other = Way::through("/system/bin/runcon", &["u:r:shell:s0"], false);
        assert_eq!(
            args(other.command(&["package", "dump", "a.b"])),
            [
                "/system/bin/runcon",
                "u:r:shell:s0",
                "/system/bin/cmd",
                "package",
                "dump",
                "a.b"
            ]
        );
        assert_eq!(quoted("it's"), "'it'\\''s'");
    }

    #[test]
    fn what_an_earlier_daemon_noted_is_told_apart_from_this_ones() {
        let file = "---- a daemon started as process 7\nold one\nold two\n\
                    ---- a daemon started as process 9\nnew\n";
        let earlier = earlier_notes(file, true);
        assert_eq!(earlier.len(), 5);
        assert_eq!(earlier[2], "old one");
        assert_eq!(earlier[3], "old two");
        // Before this daemon has written anything, all of it is earlier.
        assert_eq!(earlier_notes(file, false).len(), 7);
        assert!(earlier_notes("---- a daemon started as process 9\nnew\n", true).is_empty());
        assert!(earlier_notes("", false).is_empty());
    }

    #[test]
    fn a_program_that_does_not_end_is_not_waited_for() {
        let mut slow = Command::new("sleep");
        slow.arg("30");
        let began = Instant::now();
        assert!(run_for(slow, Duration::from_millis(200)).is_err());
        assert!(began.elapsed() < Duration::from_secs(5));
        let mut quick = Command::new("echo");
        quick.arg("7");
        let ran = run_for(quick, Duration::from_secs(5)).unwrap();
        assert!(ran.ok);
        assert_eq!(ran.out.trim(), "7");
    }
}
