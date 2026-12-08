//! One client connection: request loop and command dispatch.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use droiddbg_core::debug::Session;
use droiddbg_core::scan::{scan, ScanOptions};
use droiddbg_core::{mem, procfs, regs};
use droiddbg_proto::{
    read_frame, write_frame, Command, ErrorCode, ErrorInfo, Event, Frame, ProtoError, Reply,
    Request, Response, ServerMessage, PROTOCOL_VERSION,
};

/// Largest single memory read; clients page through bigger ranges.
const MAX_READ: u32 = 16 * 1024 * 1024;

struct Fail(ErrorCode, String);

impl From<droiddbg_core::Error> for Fail {
    fn from(e: droiddbg_core::Error) -> Self {
        Fail(e.code(), e.to_string())
    }
}

/// Shared between the request loop and the debug sessions' event sinks.
type Writer = Arc<Mutex<Box<dyn Write + Send>>>;

fn send(writer: &Writer, msg: &ServerMessage, payload: &[u8]) -> Result<(), ProtoError> {
    let mut stream = writer.lock().unwrap_or_else(|e| e.into_inner());
    write_frame(&mut *stream, msg, payload)
}

struct Conn {
    writer: Writer,
    sessions: HashMap<i32, Session>,
}

/// Serves one client until `reader` reaches end of stream.
pub fn run(mut reader: impl Read, writer: Box<dyn Write + Send>) {
    let mut conn = Conn {
        writer: Arc::new(Mutex::new(writer)),
        sessions: HashMap::new(),
    };

    loop {
        // Decode in two steps so a malformed request still gets an answer
        // carrying its id instead of killing the connection.
        let frame: Frame<serde_json::Value> = match read_frame(&mut reader) {
            Ok(frame) => frame,
            Err(ProtoError::Json(e)) => {
                let _ = conn.reply(0, Err(Fail(ErrorCode::BadRequest, e.to_string())));
                continue;
            }
            Err(_) => break,
        };
        let id = frame.msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let result = match serde_json::from_value::<Request>(frame.msg) {
            Ok(req) => conn.dispatch(req.cmd, &frame.payload),
            Err(e) => Err(Fail(ErrorCode::BadRequest, e.to_string())),
        };
        if conn.reply(id, result).is_err() {
            break;
        }
    }
    // Dropping `conn` detaches every session this client held.
}

impl Conn {
    fn reply(&self, id: u64, result: Result<(Reply, Vec<u8>), Fail>) -> Result<(), ProtoError> {
        let (response, payload) = match result {
            Ok((reply, payload)) => (
                Response {
                    id,
                    result: Some(reply),
                    error: None,
                },
                payload,
            ),
            Err(Fail(code, message)) => (
                Response {
                    id,
                    result: None,
                    error: Some(ErrorInfo { code, message }),
                },
                Vec::new(),
            ),
        };
        send(&self.writer, &ServerMessage::Response(response), &payload)
    }

    fn session(&self, pid: i32) -> Result<&Session, Fail> {
        self.sessions
            .get(&pid)
            .ok_or_else(|| Fail(ErrorCode::NotAttached, format!("not attached to {pid}")))
    }

    fn dispatch(&mut self, cmd: Command, payload: &[u8]) -> Result<(Reply, Vec<u8>), Fail> {
        let result = self.execute(cmd.clone(), payload);
        // A session whose process is gone is of no further use.
        if let Err(Fail(ErrorCode::NotAttached, _)) = &result {
            if let Some(pid) = target_pid(&cmd) {
                self.sessions.remove(&pid);
            }
        }
        result
    }

    fn execute(&mut self, cmd: Command, payload: &[u8]) -> Result<(Reply, Vec<u8>), Fail> {
        let plain = |reply: Reply| Ok((reply, Vec::new()));
        match cmd {
            Command::Hello {} => plain(Reply::Hello {
                protocol: PROTOCOL_VERSION,
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                arch: regs::ARCH.to_string(),
                pid: std::process::id() as i32,
                // SAFETY: geteuid has no preconditions.
                uid: unsafe { libc::geteuid() },
                kernel: procfs::kernel_release(),
                selinux: procfs::selinux_mode(),
            }),
            Command::ListProcesses {} => plain(Reply::Processes {
                processes: procfs::list_processes()?,
            }),
            Command::Maps { pid } => plain(Reply::Maps {
                regions: procfs::maps(pid)?,
            }),
            Command::ReadMem { pid, addr, len } => {
                if len == 0 || len > MAX_READ {
                    return Err(Fail(
                        ErrorCode::BadRequest,
                        format!("read length must be 1..={MAX_READ}"),
                    ));
                }
                let data = mem::read_memory(pid, addr, len as usize)?;
                Ok((Reply::Data { addr }, data))
            }
            Command::WriteMem { pid, addr } => {
                if payload.is_empty() {
                    return Err(Fail(ErrorCode::BadRequest, "nothing to write".into()));
                }
                let len = mem::write_memory(pid, addr, payload)? as u32;
                plain(Reply::Written { len })
            }
            Command::Scan {
                pid,
                writable_only,
                max_matches,
            } => {
                let opts = ScanOptions {
                    writable_only,
                    max_matches: max_matches as usize,
                };
                let found = scan(pid, payload, opts)?;
                plain(Reply::Matches {
                    addrs: found.addrs,
                    truncated: found.truncated,
                })
            }
            Command::Attach { pid } => {
                if self.sessions.contains_key(&pid) {
                    return Err(Fail(
                        ErrorCode::AlreadyAttached,
                        format!("already attached to {pid}"),
                    ));
                }
                let writer = Arc::clone(&self.writer);
                let sink = Box::new(move |event: Event| {
                    let _ = send(&writer, &ServerMessage::Event(event), &[]);
                });
                let session = Session::attach(pid, sink)?;
                let threads = session.threads()?;
                self.sessions.insert(pid, session);
                plain(Reply::Threads { threads })
            }
            Command::Detach { pid } => {
                let session = self.sessions.remove(&pid).ok_or_else(|| {
                    Fail(ErrorCode::NotAttached, format!("not attached to {pid}"))
                })?;
                // The process may already be gone; either way we are detached.
                let _ = session.detach();
                plain(Reply::Done {})
            }
            Command::Threads { pid } => plain(Reply::Threads {
                threads: self.session(pid)?.threads()?,
            }),
            Command::Regs { pid, tid } => plain(Reply::Regs {
                regs: self.session(pid)?.regs(tid)?,
            }),
            Command::Interrupt { pid } => {
                self.session(pid)?.interrupt()?;
                plain(Reply::Done {})
            }
            Command::Continue { pid } => {
                self.session(pid)?.cont()?;
                plain(Reply::Done {})
            }
            Command::Step { pid, tid } => plain(Reply::Stopped {
                stop: self.session(pid)?.step(tid)?,
            }),
        }
    }
}

fn target_pid(cmd: &Command) -> Option<i32> {
    match *cmd {
        Command::Threads { pid }
        | Command::Regs { pid, .. }
        | Command::Interrupt { pid }
        | Command::Continue { pid }
        | Command::Step { pid, .. } => Some(pid),
        _ => None,
    }
}
