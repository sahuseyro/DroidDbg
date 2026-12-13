//! The connection to the daemon.
//!
//! A reader thread turns the daemon's frames into a channel, so that a
//! wait for a stop can time out, which a blocking read could not.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command as Process, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use droiddbg_proto::secure::{secure, Key, SecureReader, SecureWriter, Side};
use droiddbg_proto::{
    read_frame, socket_addr, write_frame, BreakRule, Command, ErrorCode, ErrorInfo, Event,
    ExitStatus, Frame, HitRecord, Reply, Request, Response, ServerMessage, StopInfo, SyscallRecord,
};

/// How to reach a daemon.
#[derive(Debug, Clone, PartialEq)]
pub enum Transport {
    /// Start this program and talk to it over its standard streams.
    Spawn(Vec<String>),
    /// Connect to a daemon that is already listening.
    Socket(String),
    /// Wait for a daemon on another machine to connect here, and take it
    /// only if it holds the key.
    Listen(Remote),
}

type Secured = (SecureReader, SecureWriter);

/// Where daemons on other machines connect to. They are met as they
/// arrive, whether a tool is running or not, and the latest one that held
/// the key waits here until a tool needs it.
#[derive(Clone)]
pub struct Remote {
    arrived: Arc<(Mutex<Option<Secured>>, Condvar)>,
}

impl fmt::Debug for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Remote")
    }
}

impl PartialEq for Remote {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.arrived, &other.arrived)
    }
}

/// How long a tool waits for a device that has not connected yet.
const DEVICE_WAIT: Duration = Duration::from_secs(20);

impl Remote {
    /// Starts meeting the daemons that connect to `listener`.
    pub fn listen(listener: TcpListener, key: Key) -> Remote {
        let remote = Remote {
            arrived: Arc::new((Mutex::new(None), Condvar::new())),
        };
        let arrived = remote.arrived.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let from = stream
                    .peer_addr()
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_default();
                // Each on a thread of its own: one that says nothing must
                // not keep the next from being met.
                let (arrived, key) = (arrived.clone(), key.clone());
                thread::spawn(move || match secure(stream, &key, Side::Listener) {
                    Ok(pair) => {
                        eprintln!("droiddbg-mcp: a device connected from {from}");
                        *arrived.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(pair);
                        arrived.1.notify_all();
                    }
                    Err(e) => eprintln!("droiddbg-mcp: turned away {from}: {e}"),
                });
            }
        });
        remote
    }

    /// The latest daemon that connected and has not been taken yet,
    /// waiting up to `wait` for one.
    fn take(&self, wait: Duration) -> Option<Secured> {
        let (slot, came) = &*self.arrived;
        let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let (mut guard, _) = came
            .wait_timeout_while(guard, wait, |slot| slot.is_none())
            .unwrap_or_else(|e| e.into_inner());
        guard.take()
    }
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
    /// What breakpoints noted and has not been shown yet, oldest first.
    pub hits: VecDeque<HitRecord>,
    /// How many of those were thrown away, for the same reason.
    pub hits_dropped: u64,
    /// The rule of each breakpoint that has one, by its address: what the
    /// values it notes are called.
    pub rules: HashMap<u64, BreakRule>,
    /// Whether the values of the search under way are floating point.
    pub float_search: bool,
}

/// The most system calls kept for a target between two looks at its log,
/// and the most of what its breakpoints noted.
const CALLS_KEPT: usize = 20_000;

/// What a request is answered with when the daemon's answer is one this
/// version does not know.
const NOT_KNOWN: &str = "the debugger on the device answered with something this server does \
     not know: it is newer than this server, which is to be updated to the same version";

/// Hands on what the daemon sends until its stream ends. A message this
/// version does not know is passed over, so that a newer daemon can say
/// more than this one understands; one that answers a request is answered
/// with that, so that nothing waits for it for ever.
fn pass_on(mut reader: impl Read, tx: Sender<Frame<ServerMessage>>) {
    while let Ok(frame) = read_frame::<_, serde_json::Value>(&mut reader) {
        let id = frame.msg.get("id").and_then(serde_json::Value::as_u64);
        let msg = match (serde_json::from_value(frame.msg), id) {
            (Ok(msg), _) => msg,
            (Err(_), Some(id)) => ServerMessage::Response(Response {
                id,
                result: None,
                error: Some(ErrorInfo {
                    code: ErrorCode::Internal,
                    message: NOT_KNOWN.to_string(),
                }),
            }),
            (Err(_), None) => continue,
        };
        let frame = Frame {
            msg,
            payload: frame.payload,
        };
        if tx.send(frame).is_err() {
            break;
        }
    }
}

pub struct Link {
    writer: Box<dyn Write + Send>,
    incoming: Receiver<Frame<ServerMessage>>,
    next_id: u64,
    pub targets: HashMap<i32, Target>,
    child: Option<Child>,
    /// The daemon is no longer there; a new link is needed.
    pub dead: bool,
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
                Transport::Listen(remote) => {
                    let (reader, writer) = remote.take(DEVICE_WAIT).ok_or(
                        "No device is connected. Ask the person to open DroidDbg on the phone, \
                         go to Remote assistant, paste the address line they were given and \
                         switch it on; then try again.",
                    )?;
                    (Box::new(reader), Box::new(writer), None)
                }
            };
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || pass_on(reader, tx));
        Ok(Link {
            writer,
            incoming,
            next_id: 1,
            targets: HashMap::new(),
            child,
            dead: false,
        })
    }

    /// A device that has connected since this link was made, if the
    /// transport is one that devices connect to. It takes the place of the
    /// one before, which a phone that changed networks has left behind.
    pub fn newer(transport: &Transport) -> Option<Link> {
        let Transport::Listen(remote) = transport else {
            return None;
        };
        let (reader, writer) = remote.take(Duration::ZERO)?;
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || pass_on(reader, tx));
        Some(Link {
            writer: Box::new(writer),
            incoming,
            next_id: 1,
            targets: HashMap::new(),
            child: None,
            dead: false,
        })
    }

    /// Sends a command and waits for its reply.
    pub fn call(&mut self, cmd: Command, payload: &[u8]) -> Result<(Reply, Vec<u8>), String> {
        let id = self.next_id;
        self.next_id += 1;
        if let Err(e) = write_frame(&mut self.writer, &Request { id, cmd }, payload) {
            self.dead = true;
            return Err(format!("the daemon is gone: {e}"));
        }
        loop {
            let Ok(frame) = self.incoming.recv() else {
                self.dead = true;
                return Err("the daemon closed the connection".to_string());
            };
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
            Event::Hits { pid, hits } => {
                let target = self.targets.entry(pid).or_default();
                target.hits.extend(hits);
                while target.hits.len() > CALLS_KEPT {
                    target.hits.pop_front();
                    target.hits_dropped += 1;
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
