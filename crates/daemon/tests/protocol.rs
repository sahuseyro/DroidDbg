//! Drives a real daemon over a real socket with the protocol client.

use std::process::{Child, Command as Process, Stdio};
use std::thread;
use std::time::Duration;

use droiddbg_proto::{Client, Command, ErrorCode, Event, ProtoError, Reply, StopReason};
use droiddbgd::{bind, serve, Config};

fn start_daemon(name: &str) -> String {
    let addr = format!("@droiddbg-test-{}-{name}", std::process::id());
    let listener = bind(&addr).expect("bind");
    // Only root may connect by default; CI runs the tests as an ordinary user.
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let config = Config {
        allowed_uids: vec![me],
    };
    thread::spawn(move || serve(listener, config));
    addr
}

struct Target(Child);

impl Target {
    fn spawn() -> Self {
        let child = Process::new("sh")
            .args(["-c", "while :; do :; done"])
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn sh");
        thread::sleep(Duration::from_millis(100));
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

fn remote_code<T: std::fmt::Debug>(result: Result<T, ProtoError>) -> ErrorCode {
    match result {
        Err(ProtoError::Remote { code, .. }) => code,
        other => panic!("expected a remote error, got {other:?}"),
    }
}

#[test]
fn inspection_requests() {
    let mut client = Client::connect(&start_daemon("inspect")).unwrap();
    let me = std::process::id() as i32;

    match client.call(Command::Hello {}, &[]).unwrap().msg {
        Reply::Hello { protocol, pid, .. } => {
            assert_eq!(protocol, droiddbg_proto::PROTOCOL_VERSION);
            assert_eq!(pid, me);
        }
        other => panic!("{other:?}"),
    }

    match client.call(Command::ListProcesses {}, &[]).unwrap().msg {
        Reply::Processes { processes } => assert!(processes.iter().any(|p| p.pid == me)),
        other => panic!("{other:?}"),
    }

    match client.call(Command::Maps { pid: me }, &[]).unwrap().msg {
        Reply::Maps { regions } => assert!(regions.iter().any(|r| r.path == "[stack]")),
        other => panic!("{other:?}"),
    }

    // Memory round trip through the wire, including a search for it.
    let mut buffer: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(29) ^ 0x3C).collect();
    let addr = buffer.as_mut_ptr() as u64;
    let read = client
        .call(
            Command::ReadMem {
                pid: me,
                addr,
                len: 32,
            },
            &[],
        )
        .unwrap();
    assert_eq!(read.msg, Reply::Data { addr });
    assert_eq!(read.payload, buffer);

    let found = client
        .call(
            Command::Scan {
                pid: me,
                writable_only: true,
                max_matches: 50,
            },
            &read.payload,
        )
        .unwrap();
    match found.msg {
        Reply::Matches { addrs, .. } => assert!(addrs.contains(&addr)),
        other => panic!("{other:?}"),
    }

    let written = client
        .call(Command::WriteMem { pid: me, addr }, b"patched")
        .unwrap();
    assert_eq!(written.msg, Reply::Written { len: 7 });
    assert_eq!(&std::hint::black_box(&buffer)[..7], b"patched");

    assert_eq!(
        remote_code(client.call(
            Command::ReadMem {
                pid: me,
                addr: 0x10,
                len: 8
            },
            &[]
        )),
        ErrorCode::MemoryFault
    );
    assert_eq!(
        remote_code(client.call(Command::Maps { pid: i32::MAX }, &[])),
        ErrorCode::NoSuchProcess
    );
    assert_eq!(
        remote_code(client.call(
            Command::ReadMem {
                pid: me,
                addr,
                len: 0
            },
            &[]
        )),
        ErrorCode::BadRequest
    );
}

#[test]
fn debug_session_over_the_wire() {
    let mut client = Client::connect(&start_daemon("debug")).unwrap();
    let mut target = Target::spawn();
    let pid = target.pid();

    assert_eq!(
        remote_code(client.call(Command::Regs { pid, tid: pid }, &[])),
        ErrorCode::NotAttached
    );

    match client.call(Command::Attach { pid }, &[]).unwrap().msg {
        Reply::Threads { threads } => {
            assert_eq!(threads.len(), 1);
            assert!(threads[0].stopped);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        remote_code(client.call(Command::Attach { pid }, &[])),
        ErrorCode::AlreadyAttached
    );

    let pc = match client
        .call(Command::Regs { pid, tid: pid }, &[])
        .unwrap()
        .msg
    {
        Reply::Regs { regs } => regs.pc,
        other => panic!("{other:?}"),
    };
    // The instruction at pc is readable through the memory interface.
    let code = client
        .call(
            Command::ReadMem {
                pid,
                addr: pc,
                len: 4,
            },
            &[],
        )
        .unwrap();
    assert_eq!(code.payload.len(), 4);

    match client
        .call(Command::Step { pid, tid: pid }, &[])
        .unwrap()
        .msg
    {
        Reply::Stopped { stop } => assert_eq!(stop.reason, StopReason::Trap),
        other => panic!("{other:?}"),
    }

    client.call(Command::Continue { pid }, &[]).unwrap();
    assert_eq!(
        remote_code(client.call(Command::Regs { pid, tid: pid }, &[])),
        ErrorCode::NotStopped
    );

    // Killing the running target produces an exit event and ends the session.
    target.0.kill().unwrap();
    assert!(matches!(client.wait_event().unwrap(), Event::Exited { pid: p, .. } if p == pid));
    assert_eq!(
        remote_code(client.call(Command::Threads { pid }, &[])),
        ErrorCode::NotAttached
    );
}

#[test]
fn code_view_and_breakpoints_over_the_wire() {
    let mut client = Client::connect(&start_daemon("code")).unwrap();
    let target = Target::spawn();
    let pid = target.pid();
    client.call(Command::Attach { pid }, &[]).unwrap();
    let pc = match client
        .call(Command::Regs { pid, tid: pid }, &[])
        .unwrap()
        .msg
    {
        Reply::Regs { regs } => regs.pc,
        other => panic!("{other:?}"),
    };

    // A listing around the pc: instructions follow one another without
    // gaps, one of them starts at the pc, and the payload is their bytes.
    let listing = client
        .call(
            Command::Disasm {
                pid,
                addr: pc,
                before: 6,
                count: 12,
            },
            &[],
        )
        .unwrap();
    let Reply::Instructions { instructions } = listing.msg else {
        panic!("not a listing");
    };
    assert!(instructions.len() >= 12);
    let at_pc = instructions.iter().position(|i| i.addr == pc).unwrap();
    assert!(at_pc >= 1, "nothing was decoded before the pc");
    assert_eq!(instructions.len() - at_pc, 12);
    for pair in instructions.windows(2) {
        assert_eq!(pair[0].addr + pair[0].len as u64, pair[1].addr);
    }
    let total: usize = instructions.iter().map(|i| i.len as usize).sum();
    assert_eq!(listing.payload.len(), total);
    assert!(instructions.iter().all(|i| !i.text.is_empty()));

    // Symbols: a libc function is found by name, and its address is named
    // again in a listing and by a direct question.
    let found = client
        .call(
            Command::FindSymbols {
                pid,
                query: "_exit".into(),
                max: 5,
            },
            &[],
        )
        .unwrap();
    let Reply::Symbols { symbols, .. } = found.msg else {
        panic!("not symbols");
    };
    let exit = symbols[0].addr;
    assert_eq!(symbols[0].name, "_exit");
    let named = client
        .call(
            Command::Symbolize {
                pid,
                addrs: vec![exit, exit + 1, 0x10],
            },
            &[],
        )
        .unwrap();
    let Reply::Names { names } = named.msg else {
        panic!("not names");
    };
    assert_eq!(names[0].as_ref().unwrap().name, "_exit");
    assert_eq!(names[1].as_ref().unwrap().offset, 1);
    assert_eq!(names[2], None);

    let disasm_exit = Command::Disasm {
        pid,
        addr: exit,
        before: 0,
        count: 4,
    };
    let before = client.call(disasm_exit.clone(), &[]).unwrap();
    let Reply::Instructions { instructions } = &before.msg else {
        panic!("not a listing");
    };
    let symbol = instructions[0].symbol.as_ref().unwrap();
    assert_eq!((symbol.name.as_str(), symbol.offset), ("_exit", 0));

    // A breakpoint there never fires in this target, but while the target
    // runs its trap must not show up in memory reads or in listings.
    let read_exit = Command::ReadMem {
        pid,
        addr: exit,
        len: 8,
    };
    let code = client.call(read_exit.clone(), &[]).unwrap().payload;
    assert_eq!(
        client
            .call(Command::SetBreakpoint { pid, addr: exit }, &[])
            .unwrap()
            .msg,
        Reply::Breakpoints { addrs: vec![exit] }
    );
    client.call(Command::Continue { pid }, &[]).unwrap();
    assert_eq!(client.call(read_exit, &[]).unwrap().payload, code);
    assert_eq!(client.call(disasm_exit, &[]).unwrap(), before);
    assert_eq!(
        client.call(Command::Breakpoints { pid }, &[]).unwrap().msg,
        Reply::Breakpoints { addrs: vec![exit] }
    );

    // A breakpoint the loop does reach stops it and says so.
    client
        .call(Command::SetBreakpoint { pid, addr: pc }, &[])
        .unwrap();
    match client.wait_event().unwrap() {
        Event::Stopped { stop, .. } => {
            assert_eq!((stop.reason, stop.pc), (StopReason::Breakpoint, pc));
        }
        other => panic!("{other:?}"),
    }
    client
        .call(Command::RemoveBreakpoint { pid, addr: pc }, &[])
        .unwrap();

    // Stepping over and out both end in a stop, by reply or by event.
    match client
        .call(Command::StepOver { pid, tid: pid }, &[])
        .unwrap()
        .msg
    {
        Reply::Stopped { stop } => assert_eq!(stop.reason, StopReason::Trap),
        Reply::Done {} => assert!(matches!(
            client.wait_event().unwrap(),
            Event::Stopped { .. }
        )),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        client
            .call(Command::StepOut { pid, tid: pid }, &[])
            .unwrap()
            .msg,
        Reply::Done {}
    );
    assert!(matches!(
        client.wait_event().unwrap(),
        Event::Stopped { .. }
    ));
    assert_eq!(
        remote_code(client.call(Command::RunTo { pid, addr: 0x10 }, &[])),
        ErrorCode::MemoryFault
    );
}

#[test]
fn stack_registers_and_watchpoints_over_the_wire() {
    use droiddbg_proto::{WatchAccess, Watchpoint};

    let mut client = Client::connect(&start_daemon("stack")).unwrap();
    let target = Target::spawn();
    let pid = target.pid();
    client.call(Command::Attach { pid }, &[]).unwrap();
    let Reply::Regs { regs } = client
        .call(Command::Regs { pid, tid: pid }, &[])
        .unwrap()
        .msg
    else {
        panic!("not registers");
    };

    // The innermost frame is where the thread is, and no frame is below
    // the stack pointer.
    let Reply::Frames { frames } = client
        .call(
            Command::Backtrace {
                pid,
                tid: pid,
                max: 32,
            },
            &[],
        )
        .unwrap()
        .msg
    else {
        panic!("not frames");
    };
    assert_eq!(frames[0].pc, regs.pc);
    assert_eq!(frames[0].sp, regs.sp);
    assert!(frames.iter().all(|f| f.sp >= regs.sp));

    let name = regs.values[0].name.clone();
    let Reply::Regs { regs: changed } = client
        .call(
            Command::SetReg {
                pid,
                tid: pid,
                name,
                value: 77,
            },
            &[],
        )
        .unwrap()
        .msg
    else {
        panic!("not registers");
    };
    assert_eq!(changed.values[0].value, 77);

    let watch = Watchpoint {
        addr: regs.sp & !7,
        len: 8,
        access: WatchAccess::ReadWrite,
    };
    let set = client
        .call(
            Command::SetWatchpoint {
                pid,
                addr: watch.addr,
                len: watch.len,
                access: watch.access,
            },
            &[],
        )
        .unwrap();
    assert_eq!(
        set.msg,
        Reply::Watchpoints {
            watchpoints: vec![watch]
        }
    );
    let removed = client
        .call(
            Command::RemoveWatchpoint {
                pid,
                addr: watch.addr,
            },
            &[],
        )
        .unwrap();
    assert_eq!(
        removed.msg,
        Reply::Watchpoints {
            watchpoints: vec![]
        }
    );
    assert_eq!(
        remote_code(client.call(Command::Watchpoints { pid: pid + 1 }, &[])),
        ErrorCode::NotAttached
    );
}

#[test]
fn disconnect_releases_the_target() {
    let addr = start_daemon("release");
    let mut target = Target::spawn();
    let pid = target.pid();

    let mut first = Client::connect(&addr).unwrap();
    first.call(Command::Attach { pid }, &[]).unwrap();
    drop(first);

    // The daemon detaches when the client goes away; retry until it has.
    let mut second = Client::connect(&addr).unwrap();
    let attached = (0..50).any(|_| {
        thread::sleep(Duration::from_millis(20));
        second.call(Command::Attach { pid }, &[]).is_ok()
    });
    assert!(attached, "target was not released after disconnect");
    second.call(Command::Detach { pid }, &[]).unwrap();
    assert!(target.0.try_wait().unwrap().is_none());
}

#[test]
fn malformed_request_gets_an_error_not_a_hangup() {
    use droiddbg_proto::{read_frame, write_frame, Frame, ServerMessage};
    use std::os::unix::net::UnixStream;

    let addr = start_daemon("malformed");
    let mut stream =
        UnixStream::connect_addr(&droiddbg_proto::socket_addr(&addr).unwrap()).unwrap();
    write_frame(
        &mut stream,
        &serde_json::json!({"id": 5, "method": "no_such_method"}),
        &[],
    )
    .unwrap();
    let frame: Frame<ServerMessage> = read_frame(&mut stream).unwrap();
    match frame.msg {
        ServerMessage::Response(resp) => {
            assert_eq!(resp.id, 5);
            assert_eq!(resp.error.unwrap().code, ErrorCode::BadRequest);
        }
        other => panic!("{other:?}"),
    }
    // The connection is still usable.
    write_frame(
        &mut stream,
        &serde_json::json!({"id": 6, "method": "hello"}),
        &[],
    )
    .unwrap();
    let frame: Frame<ServerMessage> = read_frame(&mut stream).unwrap();
    assert!(matches!(frame.msg, ServerMessage::Response(r) if r.id == 6 && r.result.is_some()));
}

#[test]
fn stdio_mode_serves_one_client_and_exits_with_it() {
    use droiddbg_proto::{read_frame, write_frame, Frame, Request, ServerMessage};

    let mut daemon = Process::new(env!("CARGO_BIN_EXE_droiddbgd"))
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn droiddbgd");
    let mut stdin = daemon.stdin.take().unwrap();
    let mut stdout = daemon.stdout.take().unwrap();

    let request = Request {
        id: 1,
        cmd: Command::Hello {},
    };
    write_frame(&mut stdin, &request, &[]).unwrap();
    let frame: Frame<ServerMessage> = read_frame(&mut stdout).unwrap();
    match frame.msg {
        ServerMessage::Response(resp) => match resp.result {
            Some(Reply::Hello { pid, .. }) => assert_eq!(pid, daemon.id() as i32),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }

    // Closing the pipe is the only shutdown signal the daemon gets.
    drop(stdin);
    assert!(daemon.wait().unwrap().success());
}
