//! Drives a real daemon over a real socket with the protocol client.

use std::process::{Child, Command as Process, Stdio};
use std::thread;
use std::time::Duration;

use droiddbg_proto::signature::Signature;
use droiddbg_proto::{
    BreakRule, BreakpointInfo, Client, Command, ErrorCode, Event, ProtoError, Reply, StopReason,
};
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

/// The request for a breakpoint that stops every time it is reached.
fn plain_breakpoint(pid: i32, addr: u64) -> Command {
    Command::SetBreakpoint {
        pid,
        addr,
        rule: BreakRule::default(),
    }
}

/// The addresses a list of breakpoints names, and what it says of each.
fn breakpoints_in(reply: Reply) -> (Vec<u64>, Vec<BreakpointInfo>) {
    match reply {
        Reply::Breakpoints { addrs, details } => (addrs, details),
        other => panic!("{other:?}"),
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
                max_matches: 10_000,
            },
            &read.payload,
        )
        .unwrap();
    match found.msg {
        Reply::Matches { addrs, .. } => assert!(addrs.contains(&addr)),
        other => panic!("{other:?}"),
    }

    // As a signature that leaves two bytes and half of a third open, the
    // same search also finds a copy that differs in just those.
    let mut variant = buffer.clone();
    variant[3] ^= 0xff;
    variant[4] ^= 0x5a;
    variant[9] ^= 0x0f;
    let variant_addr = variant.as_ptr() as u64;
    let mut signature = Signature::exact(&buffer);
    signature.mask[3] = 0;
    signature.mask[4] = 0;
    signature.mask[9] = 0xf0;
    // Every buffer that has carried the bytes holds a copy too, so the
    // search is let list them all rather than the first few.
    let mut search = |start: Option<u64>, end: Option<u64>, payload: &[u8]| {
        let cmd = Command::FindSignature {
            pid: me,
            start,
            end,
            writable_only: true,
            max_matches: 10_000,
        };
        client.call(cmd, payload).map(|found| match found.msg {
            Reply::Matches { addrs, .. } => addrs,
            other => panic!("{other:?}"),
        })
    };
    let anywhere = search(None, None, &signature.payload()).unwrap();
    assert!(anywhere.contains(&addr) && anywhere.contains(&variant_addr));
    // Kept to the copy's own addresses, nothing else is found.
    let there = search(
        Some(variant_addr),
        Some(variant_addr + 32),
        &signature.payload(),
    );
    assert_eq!(there.unwrap(), vec![variant_addr]);
    let short = search(
        Some(variant_addr),
        Some(variant_addr + 31),
        &signature.payload(),
    );
    assert!(short.unwrap().is_empty());
    // A payload that is no pattern and mask, and a mask that leaves all open.
    assert_eq!(
        remote_code(search(None, None, &[1, 2, 3])),
        ErrorCode::BadRequest
    );
    assert_eq!(
        remote_code(search(None, None, &[1, 2, 0xf0, 0x0f])),
        ErrorCode::BadRequest
    );
    std::hint::black_box(&variant);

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
    // Neither a package name, nor a system that has apps to start.
    for package in ["; reboot", "com.example.app"] {
        assert_eq!(
            remote_code(client.call(
                Command::Launch {
                    package: package.into()
                },
                &[]
            )),
            ErrorCode::BadRequest
        );
    }
}

#[inline(never)]
fn called_from_the_test(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_mul(31)
}

/// A listing says what an operand leads to: the text at an address the
/// code takes, and the function behind a pointer it loads or calls through.
#[test]
fn listing_names_strings_and_pointers() {
    use droiddbg_proto::Refers;

    let mut client = Client::connect(&start_daemon("refers")).unwrap();
    let pid = std::process::id() as i32;

    // Code that takes the address 16 bytes in and goes through the pointer
    // 48 bytes in, with a text and a pointer to a function of ours there.
    #[cfg(target_arch = "x86_64")]
    let code: &[u8] = &[
        0x48, 0x8d, 0x3d, 0x09, 0, 0, 0, // lea rdi, [rip + 9]
        0xff, 0x15, 0x23, 0, 0, 0,    // call qword [rip + 0x23]
        0xc3, // ret
    ];
    #[cfg(target_arch = "aarch64")]
    let code: &[u8] = &[
        0x80, 0x00, 0x00, 0x10, // adr x0, +16
        0x61, 0x01, 0x00, 0x58, // ldr x1, +44
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let callee = called_from_the_test as *const () as u64;
    let mut image = Box::new([0u8; 64]);
    image[..code.len()].copy_from_slice(code);
    image[16..38].copy_from_slice(b"hello from the listing");
    image[48..56].copy_from_slice(&callee.to_le_bytes());
    let base = image.as_ptr() as u64;

    let reply = client
        .call(
            Command::Disasm {
                pid,
                addr: base,
                before: 0,
                count: 2,
                mode: None,
            },
            &[],
        )
        .unwrap();
    // This process is no 32-bit ARM one, so no encoding is named.
    let Reply::Instructions {
        instructions,
        mode: None,
    } = reply.msg
    else {
        panic!("{:?}", reply.msg);
    };
    assert_eq!(instructions[0].target, Some(base + 16));
    assert_eq!(
        instructions[0].refers,
        Some(Refers::String {
            text: "hello from the listing".into(),
            wide: false,
            cut: false,
        }),
        "{instructions:#?}"
    );
    assert_eq!(instructions[1].target, Some(base + 48));
    match &instructions[1].refers {
        Some(Refers::Pointer { addr, symbol }) => {
            assert_eq!(*addr, callee);
            let name = &symbol.as_ref().expect("the test binary has symbols").name;
            assert!(name.contains("called_from_the_test"), "{name}");
        }
        other => panic!("{other:?}"),
    }
}

/// Something for the decompiler: a loop, a text and a call into libc.
#[inline(never)]
extern "C" fn count_in_greeting(letter: u8) -> usize {
    let greeting = b"25 letters of greeting\0";
    // SAFETY: the text ends in a zero.
    let len = unsafe { libc::atoi(greeting.as_ptr().cast()) } as usize;
    let mut found = 0;
    for &byte in &greeting[..len.min(greeting.len())] {
        if byte == letter {
            found += 1;
        }
    }
    found
}

#[test]
fn a_function_comes_back_as_c() {
    let mut client = Client::connect(&start_daemon("decompile")).unwrap();
    let pid = std::process::id() as i32;
    assert_eq!(count_in_greeting(std::hint::black_box(b'e')), 4);

    // From an address inside it, the whole function.
    let inside = count_in_greeting as *const () as u64 + 4;
    let reply = client
        .call(
            Command::Decompile {
                pid,
                addr: inside,
                mode: None,
            },
            &[],
        )
        .unwrap();
    let Reply::Pseudocode {
        entry,
        symbol,
        text,
    } = reply.msg
    else {
        panic!("{:?}", reply.msg);
    };
    assert_eq!(entry, inside - 4);
    let symbol = symbol.expect("the test binary has symbols");
    assert!(symbol.name.contains("count_in_greeting"), "{symbol:?}");
    assert_eq!(symbol.offset, 0);
    assert!(text.contains("count_in_greeting("), "{text}");
    // The call is named although it goes through a table of addresses, and
    // the address it is given is shown as the text there.
    assert!(text.contains("= atoi("), "{text}");
    assert!(text.contains("\"25 letters of greeting\""), "{text}");
    assert!(text.contains("return"), "{text}");

    let nowhere = client.call(
        Command::Decompile {
            pid,
            addr: 8,
            mode: None,
        },
        &[],
    );
    assert_eq!(remote_code(nowhere), ErrorCode::MemoryFault);
}

#[test]
fn strings_references_patches_and_value_search() {
    use droiddbg_proto::{RefKind, ScanFilter, ValueKind};

    let mut client = Client::connect(&start_daemon("analysis")).unwrap();
    let pid = std::process::id() as i32;

    // Strings: plain and wide text in a buffer of our own, filtered by a query.
    let mut text = vec![0u8; 4096];
    text[100..118].copy_from_slice(b"droiddbg-test-flag");
    for (i, c) in b"WideSecret".iter().enumerate() {
        text[300 + 2 * i] = *c;
    }
    let base = text.as_ptr() as u64;
    let strings = |client: &mut Client, query: &str| match client
        .call(
            Command::Strings {
                pid,
                addr: base,
                len: text.len() as u64,
                min_len: 6,
                query: query.into(),
                max: 100,
            },
            &[],
        )
        .unwrap()
        .msg
    {
        Reply::Strings { strings, truncated } => {
            assert!(!truncated);
            strings
        }
        other => panic!("{other:?}"),
    };
    let all = strings(&mut client, "");
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(
        (all[0].addr, all[0].text.as_str(), all[0].wide),
        (base + 100, "droiddbg-test-flag", false)
    );
    assert_eq!(
        (all[1].addr, all[1].text.as_str(), all[1].wide),
        (base + 300, "WideSecret", true)
    );
    let some = strings(&mut client, "SECRET");
    assert_eq!(some.len(), 1);
    assert_eq!(some[0].addr, base + 300);

    // References: the call below, and a pointer kept in memory.
    assert_eq!(called_from_the_test(2), 62);
    let function = called_from_the_test as *const () as u64;
    let holder = Box::new(std::hint::black_box(function));
    match client
        .call(
            Command::FindRefs {
                pid,
                addr: function,
                max: 500,
            },
            &[],
        )
        .unwrap()
        .msg
    {
        Reply::Refs { refs, truncated } => {
            assert!(!truncated);
            let call = refs
                .iter()
                .find(|r| r.kind == RefKind::Call)
                .unwrap_or_else(|| panic!("no call among {refs:x?}"));
            let from = call.symbol.as_ref().expect("the caller has a name");
            assert!(from.name.contains("strings_references_patches"), "{from:?}");
            let at = &*holder as *const u64 as u64;
            assert!(refs
                .iter()
                .any(|r| r.kind == RefKind::Pointer && r.addr == at));
        }
        other => panic!("{other:?}"),
    }

    // Patches: two writes that touch are one patch, and reverting restores.
    let mut data = *b"0123456789abcdef";
    let addr = data.as_mut_ptr() as u64;
    client
        .call(
            Command::WriteMem {
                pid,
                addr: addr + 2,
            },
            b"XY",
        )
        .unwrap();
    client
        .call(
            Command::WriteMem {
                pid,
                addr: addr + 4,
            },
            b"Z",
        )
        .unwrap();
    client
        .call(
            Command::WriteMem {
                pid,
                addr: addr + 12,
            },
            b"!!",
        )
        .unwrap();
    let listed = client.call(Command::Patches { pid }, &[]).unwrap();
    match &listed.msg {
        Reply::Patches { patches } => {
            let ours: Vec<_> = patches
                .iter()
                .filter(|p| (addr..addr + 16).contains(&p.addr))
                .collect();
            assert_eq!(ours.len(), 2, "{patches:?}");
            assert_eq!((ours[0].addr, ours[0].len), (addr + 2, 3));
            assert_eq!((ours[1].addr, ours[1].len), (addr + 12, 2));
            // Each patch's original bytes, then what is there now.
            let total: usize = patches.iter().map(|p| 2 * p.len as usize).sum();
            assert_eq!(listed.payload.len(), total);
            let skip: usize = patches
                .iter()
                .take_while(|p| p.addr != addr + 2)
                .map(|p| 2 * p.len as usize)
                .sum();
            assert_eq!(&listed.payload[skip..skip + 6], b"234XYZ");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(&std::hint::black_box(data)[..6], b"01XYZ5");

    match client
        .call(
            Command::RevertPatch {
                pid,
                addr: Some(addr + 3),
            },
            &[],
        )
        .unwrap()
        .msg
    {
        Reply::Patches { patches } => {
            assert!(patches.iter().all(|p| p.addr != addr + 2));
            assert!(patches.iter().any(|p| p.addr == addr + 12));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(&std::hint::black_box(data), b"0123456789ab!!ef");
    assert_eq!(
        remote_code(client.call(
            Command::RevertPatch {
                pid,
                addr: Some(addr + 3)
            },
            &[]
        )),
        ErrorCode::BadRequest
    );
    match client
        .call(Command::RevertPatch { pid, addr: None }, &[])
        .unwrap()
        .msg
    {
        Reply::Patches { patches } => assert!(patches.is_empty()),
        other => panic!("{other:?}"),
    }
    assert_eq!(&std::hint::black_box(data), b"0123456789abcdef");

    // Value search: find a number, change it, and narrow the search down.
    assert_eq!(
        remote_code(client.call(
            Command::ScanRefine {
                pid,
                filter: ScanFilter::Changed,
                max: 10
            },
            &[]
        )),
        ErrorCode::BadRequest
    );
    let mut cells = vec![0u32; 1024];
    for i in [7, 300, 900] {
        cells[i] = 0x0dd1_5eed;
    }
    let cell = |i: usize| cells.as_ptr() as u64 + 4 * i as u64;
    let (first, second) = (cell(7), cell(300));
    match client
        .call(
            Command::ScanNew {
                pid,
                kind: ValueKind::Int,
                writable_only: true,
                max: 100,
            },
            &0x0dd1_5eedu32.to_le_bytes(),
        )
        .unwrap()
        .msg
    {
        Reply::ScanSet {
            count,
            addrs,
            width,
            truncated,
        } => {
            assert!(count >= 3);
            assert_eq!(width, 4);
            assert!(!truncated);
            assert!(addrs.contains(&first) && addrs.contains(&second));
        }
        other => panic!("{other:?}"),
    }
    std::hint::black_box(&mut cells)[300] += 10;
    let narrowed = client
        .call(
            Command::ScanRefine {
                pid,
                filter: ScanFilter::Increased,
                max: 100,
            },
            &[],
        )
        .unwrap();
    match narrowed.msg {
        Reply::ScanSet { count, addrs, .. } => {
            // The daemon runs inside this process, so a stale copy of the
            // value in memory it has since reused may pass as well.
            assert_eq!(count, addrs.len() as u64);
            let at = addrs
                .iter()
                .position(|a| *a == second)
                .unwrap_or_else(|| panic!("the changed cell is not among {addrs:x?}"));
            assert!(!addrs.contains(&first));
            assert_eq!(
                narrowed.payload[4 * at..4 * at + 4],
                0x0dd1_5ef7u32.to_le_bytes()
            );
        }
        other => panic!("{other:?}"),
    }
    client.call(Command::ScanClear { pid }, &[]).unwrap();
    assert_eq!(
        remote_code(client.call(
            Command::ScanRefine {
                pid,
                filter: ScanFilter::Any,
                max: 10
            },
            &[]
        )),
        ErrorCode::BadRequest
    );
}

#[test]
fn system_calls_over_the_wire() {
    let mut client = Client::connect(&start_daemon("syscalls")).unwrap();
    let child = Process::new("sh")
        .args(["-c", "while :; do read line < /proc/version; done"])
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn sh");
    thread::sleep(Duration::from_millis(100));
    let target = Target(child);
    let pid = target.pid();

    assert_eq!(
        remote_code(client.call(
            Command::TraceSyscalls {
                pid,
                enabled: true,
                only: Vec::new()
            },
            &[]
        )),
        ErrorCode::NotAttached
    );
    client.call(Command::Attach { pid }, &[]).unwrap();
    client.call(Command::Continue { pid }, &[]).unwrap();
    client
        .call(
            Command::TraceSyscalls {
                pid,
                enabled: true,
                only: vec!["openat".into(), "open".into()],
            },
            &[],
        )
        .unwrap();
    let mut seen = 0;
    while seen < 10 {
        match client.wait_event().unwrap() {
            Event::Syscalls { pid: p, calls } => {
                assert_eq!(p, pid);
                for call in &calls {
                    assert!(call.name.starts_with("open"), "{call:?}");
                    assert_eq!(call.path.as_deref(), Some("/proc/version"));
                    assert!(call.ret.is_some_and(|fd| fd >= 0));
                }
                seen += calls.len();
            }
            other => panic!("{other:?}"),
        }
    }
    client
        .call(
            Command::TraceSyscalls {
                pid,
                enabled: false,
                only: Vec::new(),
            },
            &[],
        )
        .unwrap();
    client.call(Command::Detach { pid }, &[]).unwrap();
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
                mode: None,
            },
            &[],
        )
        .unwrap();
    let Reply::Instructions { instructions, .. } = listing.msg else {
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
                only: None,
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
    let Reply::Names { names, images } = named.msg else {
        panic!("not names");
    };
    // The file's own addresses: one apart, as the two in memory are, and
    // in the file the symbol is in.
    let image = |index: usize| images[index].clone().unwrap();
    assert_eq!(image(0).module, names[0].as_ref().unwrap().module);
    assert_eq!(image(1).addr, image(0).addr + 1);
    assert!(image(0).addr <= exit);
    assert_eq!(images[2], None);
    assert_eq!(names[0].as_ref().unwrap().name, "_exit");
    assert_eq!(names[1].as_ref().unwrap().offset, 1);
    assert_eq!(names[2], None);

    let disasm_exit = Command::Disasm {
        pid,
        addr: exit,
        before: 0,
        count: 4,
        mode: None,
    };
    let before = client.call(disasm_exit.clone(), &[]).unwrap();
    let Reply::Instructions { instructions, .. } = &before.msg else {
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
    let set = client.call(plain_breakpoint(pid, exit), &[]).unwrap().msg;
    assert_eq!(breakpoints_in(set).0, vec![exit]);
    client.call(Command::Continue { pid }, &[]).unwrap();
    assert_eq!(client.call(read_exit, &[]).unwrap().payload, code);
    assert_eq!(client.call(disasm_exit, &[]).unwrap(), before);
    // One that just stops has no rule, and has not been reached.
    let (addrs, details) =
        breakpoints_in(client.call(Command::Breakpoints { pid }, &[]).unwrap().msg);
    assert_eq!(addrs, vec![exit]);
    assert_eq!(details.len(), 1);
    assert!(details[0].rule.is_plain());
    assert_eq!((details[0].addr, details[0].hits), (exit, 0));

    // A breakpoint the loop does reach stops it and says so.
    client.call(plain_breakpoint(pid, pc), &[]).unwrap();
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
fn rules_notes_and_signals_over_the_wire() {
    let mut client = Client::connect(&start_daemon("rules")).unwrap();
    let target = Target::spawn();
    let pid = target.pid();
    client.call(Command::Attach { pid }, &[]).unwrap();
    let registers = |client: &mut Client| match client
        .call(Command::Regs { pid, tid: pid }, &[])
        .unwrap()
        .msg
    {
        Reply::Regs { regs } => regs,
        other => panic!("{other:?}"),
    };
    // The shell's loop comes by where it was stopped again and again.
    let pc = registers(&mut client).pc;
    let with_rule = |rule: BreakRule| Command::SetBreakpoint {
        pid,
        addr: pc,
        rule,
    };
    let set = |client: &mut Client| {
        breakpoints_in(client.call(Command::Breakpoints { pid }, &[]).unwrap().msg)
    };

    // What is wrong with a rule is said when it is given, and nothing is set.
    let wrong = BreakRule {
        condition: "arg0 ==".into(),
        ..BreakRule::default()
    };
    match client.call(with_rule(wrong), &[]) {
        Err(ProtoError::Remote { code, message }) => {
            assert_eq!(code, ErrorCode::BadRequest);
            assert!(message.contains("arg0 =="), "{message}");
        }
        other => panic!("{other:?}"),
    }
    let returns_without_log = BreakRule {
        returns: true,
        ..BreakRule::default()
    };
    assert_eq!(
        remote_code(client.call(with_rule(returns_without_log), &[])),
        ErrorCode::BadRequest
    );
    assert!(set(&mut client).0.is_empty());

    // One that only notes never stops the target. It lets two arrivals
    // by, notes three, says of the third that it is the last, and is gone.
    let noting = BreakRule {
        log: true,
        capture: vec!["pc".into(), "tid".into(), "[0]".into()],
        skip: 2,
        limit: 3,
        ..BreakRule::default()
    };
    let (addrs, details) = breakpoints_in(client.call(with_rule(noting.clone()), &[]).unwrap().msg);
    assert_eq!(addrs, vec![pc]);
    assert_eq!(details[0].rule, noting);
    client.call(Command::Continue { pid }, &[]).unwrap();
    let mut noted = Vec::new();
    while noted.len() < 3 {
        match client.wait_event().unwrap() {
            Event::Hits { pid: of, hits } => {
                assert_eq!(of, pid);
                noted.extend(hits);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(noted.len(), 3);
    for (nth, hit) in noted.iter().enumerate() {
        assert_eq!((hit.addr, hit.tid, hit.count), (pc, pid, nth as u64 + 3));
        assert_eq!(hit.values.len(), 3);
        assert_eq!(hit.values[0].value, pc);
        assert_eq!(hit.values[1].value, pid as u64);
        // There is nothing to read at address 0, and that is what is noted.
        assert!(hit.values[2].error.is_some());
        assert_eq!((hit.ret, hit.last), (None, nth == 2));
    }
    assert!(set(&mut client).0.is_empty());

    // A condition that cannot be worked out lets every arrival by, and
    // the breakpoint says how often that was and why.
    let unreadable = BreakRule {
        condition: "[0] == 1".into(),
        ..BreakRule::default()
    };
    client.call(with_rule(unreadable), &[]).unwrap();
    thread::sleep(Duration::from_millis(100));
    let (_, details) = set(&mut client);
    assert_eq!(details[0].hits, 0);
    assert!(details[0].failed > 0);
    assert!(details[0].failure.is_some());

    // Put in its place, one whose condition holds stops the target, and
    // what it notes of the arrival comes before the stop.
    let holding = BreakRule {
        condition: format!("pc == {pc:#x} && tid == {pid}"),
        capture: vec!["sp".into()],
        ..BreakRule::default()
    };
    client.call(with_rule(holding), &[]).unwrap();
    let mut noted = Vec::new();
    let stop = loop {
        match client.wait_event().unwrap() {
            Event::Hits { hits, .. } => noted.extend(hits),
            Event::Stopped { stop, .. } => break stop,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!((stop.reason, stop.pc), (StopReason::Breakpoint, pc));
    assert_eq!(noted.len(), 1);
    assert_eq!((noted[0].count, noted[0].last), (1, false));
    assert_eq!(noted[0].values[0].value, registers(&mut client).sp);
    let (_, details) = set(&mut client);
    assert_eq!((details[0].hits, details[0].failed), (1, 0));
    client
        .call(Command::RemoveBreakpoint { pid, addr: pc }, &[])
        .unwrap();

    // Which signals the target is stopped for can be asked and chosen.
    let signals = |client: &mut Client, stop: Option<Vec<i32>>| {
        client
            .call(Command::Signals { pid, stop }, &[])
            .map(|reply| {
                let Reply::Signals { stop } = reply.msg else {
                    panic!("not signals");
                };
                stop
            })
    };
    assert_eq!(signals(&mut client, None).unwrap(), vec![4, 6, 7, 8]);
    assert_eq!(
        remote_code(signals(&mut client, Some(vec![libc::SIGKILL]))),
        ErrorCode::BadRequest
    );
    assert_eq!(
        signals(&mut client, Some(vec![libc::SIGUSR1])).unwrap(),
        vec![libc::SIGUSR1]
    );
    // There is none to drop before the target was stopped for one.
    assert_eq!(
        remote_code(client.call(Command::DropSignal { pid }, &[])),
        ErrorCode::BadRequest
    );
    client.call(Command::Continue { pid }, &[]).unwrap();
    // SAFETY: kill has no preconditions.
    unsafe { libc::kill(pid, libc::SIGUSR1) };
    let stop = match client.wait_event().unwrap() {
        Event::Stopped { stop, .. } => stop,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        (stop.reason, stop.signal),
        (StopReason::Signal, libc::SIGUSR1)
    );
    // It says who sent it, which was this very process.
    assert_eq!(stop.sender, Some(std::process::id() as i32));
    assert_eq!(stop.addr, None);

    // Left to reach the shell the signal would end it. Dropped, it never
    // does, and the shell runs on.
    assert_eq!(
        client.call(Command::DropSignal { pid }, &[]).unwrap().msg,
        Reply::Done {}
    );
    client.call(Command::Continue { pid }, &[]).unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(matches!(
        client.call(Command::Threads { pid }, &[]).unwrap().msg,
        Reply::Threads { .. }
    ));
    assert!(client.take_events().is_empty());
    client.call(Command::Detach { pid }, &[]).unwrap();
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
