//! The connection to the daemon.
//!
//! A reader thread turns the daemon's frames into a channel, so that a
//! wait for a stop can time out, which a blocking read could not.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command as Process, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use droiddbg_proto::{
    read_frame, socket_addr, write_frame, Command, Event, ExitStatus, Frame, Reply, Request,
    ServerMessage, StopInfo, SyscallRecord,
};

/// How to reach a daemon.
#[derive(Debug, Clone, PartialEq)]
pub enum Transport {
    /// Start this program and talk to it over its standard streams.
    Spawn(Vec<String>),
    /// Connect to a daemon that is already listening.
    Socket(String),
}

/// What is known about a process this client is attached to.
#[derive(Debug, Default)]
pub struct Target {
    /// The last stop, while the process is still stopped there.
    pub stop: Option<StopInfo>,
    /// A stop that arrived and has not been shown yet.
    pub unseen: bool,
    pub exited: Option<ExitStatus>,
    /// The thread that commands act on unless told otherwise.
    pub tid: i32,
    /// System calls logged and not shown yet, oldest first.
    pub calls: VecDeque<SyscallRecord>,
    /// How many were thrown away because nobody asked for them in time.
    pub calls_dropped: u64,
    /// Whether the values of the search under way are floating point.
    pub float_search: bool,
}

/// The most system calls kept for a target between two looks at its log.
const CALLS_KEPT: usize = 20_000;

pub struct Link {
    writer: Box<dyn Write + Send>,
    incoming: Receiver<Frame<ServerMessage>>,
    next_id: u64,
    pub targets: HashMap<i32, Target>,
    child: Option<Child>,
}

impl Link {
    pub fn open(transport: &Transport) -> Result<Link, String> {
        let (reader, writer, child): (Box<dyn Read + Send>, Box<dyn Write + Send>, _) =
            match transport {
                Transport::Spawn(command) => {
                    let mut child = Process::new(&command[0])
                        .args(&command[1..])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::inherit())
                        .spawn()
                        .map_err(|e| format!("cannot start {}: {e}", command[0]))?;
                    let stdin = child.stdin.take().expect("piped stdin");
                    let stdout = child.stdout.take().expect("piped stdout");
                    (Box::new(stdout), Box::new(stdin), Some(child))
                }
                Transport::Socket(addr) => {
                    let connect = || UnixStream::connect_addr(&socket_addr(addr)?);
                    let stream = connect().map_err(|e| format!("cannot connect to {addr}: {e}"))?;
                    let reader = stream.try_clone().map_err(|e| e.to_string())?;
                    (Box::new(reader), Box::new(stream), None)
                }
            };
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = reader;
            while let Ok(frame) = read_frame::<_, ServerMessage>(&mut reader) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        Ok(Link {
            writer,
            incoming,
            next_id: 1,
            targets: HashMap::new(),
            child,
        })
    }

    /// Sends a command and waits for its reply.
    pub fn call(&mut self, cmd: Command, payload: &[u8]) -> Result<(Reply, Vec<u8>), String> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.writer, &Request { id, cmd }, payload)
            .map_err(|e| format!("the daemon is gone: {e}"))?;
        loop {
            let frame = self
                .incoming
                .recv()
                .map_err(|_| "the daemon closed the connection".to_string())?;
            match frame.msg {
                ServerMessage::Event(event) => self.note(event),
                ServerMessage::Response(response) if response.id == id => {
                    if let Some(error) = response.error {
                        return Err(format!("{:?}: {}", error.code, error.message));
                    }
                    let reply = response.result.ok_or("the daemon sent an empty reply")?;
                    return Ok((reply, frame.payload));
                }
                ServerMessage::Response(_) => {}
            }
        }
    }

    fn note(&mut self, event: Event) {
        match event {
            Event::Stopped { pid, stop } => {
                let target = self.targets.entry(pid).or_default();
                target.tid = stop.tid;
                target.stop = Some(stop);
                target.unseen = true;
            }
            Event::Exited { pid, status } => {
                let target = self.targets.entry(pid).or_default();
                target.stop = None;
                target.exited = Some(status);
                target.unseen = true;
            }
            Event::Syscalls { pid, calls } => {
                let target = self.targets.entry(pid).or_default();
                target.calls.extend(calls);
                while target.calls.len() > CALLS_KEPT {
                    target.calls.pop_front();
                    target.calls_dropped += 1;
                }
            }
        }
    }

    /// Takes in what arrives within `time`, whatever it is.
    pub fn listen(&mut self, time: Duration) {
        let deadline = Instant::now() + time;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.incoming.recv_timeout(left) {
                Ok(frame) => {
                    if let ServerMessage::Event(event) = frame.msg {
                        self.note(event);
                    }
                }
                Err(_) => return,
            }
        }
    }

    /// Takes in events that have arrived, waiting up to `timeout` for `pid`
    /// to stop or exit. Returns whether it did.
    pub fn wait(&mut self, pid: i32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.targets.get(&pid).is_some_and(|t| t.unseen) {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.incoming.recv_timeout(left) {
                Ok(frame) => {
                    if let ServerMessage::Event(event) = frame.msg {
                        self.note(event);
                    }
                }
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    return false
                }
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Closing its stdin is what tells the daemon to detach and exit.
            self.writer = Box::new(std::io::sink());
            let _ = child.wait();
        }
    }
}
