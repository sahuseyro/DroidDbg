//! One client connection: request loop and command dispatch.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use droiddbg_core::debug::Session;
use droiddbg_core::disasm::{self, Arch, Takes};
use droiddbg_core::patch::PatchSet;
use droiddbg_core::scan::{scan, scan_signature, ScanOptions, ValueSearch};
use droiddbg_core::symbols::{Process, Symbols};
use droiddbg_core::{arm32, changed, ehabi, jni, mem, procfs, refs, regs, strings, unwind};
use droiddbg_proto::signature::Signature;
use droiddbg_proto::{
    guard, read_frame, write_frame, BreakpointInfo, CodeChange, CodeMode, Command, ComparedCode,
    ErrorCode, ErrorInfo, Event, Frame, FunctionInfo, ImportSlot, Instruction, InstructionKind,
    NativeMethodInfo, ProtoError, Reference, Refers, Registers, Reply, Request, Response,
    ServerMessage, StackFrame, SymbolRef, Watchpoint, PROTOCOL_VERSION,
};

use crate::{android, anr, launch, pseudo};

/// How much memory is read to see whether an address holds a text.
const TEXT_PEEK: usize = 400;

/// Most frames one backtrace returns.
const MAX_FRAMES: usize = 256;

/// Largest single memory read; clients page through bigger ranges.
const MAX_READ: u32 = 16 * 1024 * 1024;
/// Most instructions one request disassembles, on either side of its address.
const MAX_INSTRUCTIONS: u32 = 1024;
/// Most addresses one request names, and most symbols one search returns.
const MAX_NAMES: usize = 4096;
/// Most threads asked where the runtime of a Java program describes them.
const MAX_HINTS: usize = 64;
/// Most strings, references or search results one reply lists.
const MAX_LISTED: u32 = 10_000;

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

/// How far a client may go. A client on this device is the person holding
/// it; one that came in over the network is held back unless that person
/// said otherwise.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Policy {
    /// Memory and registers may be changed.
    pub write: bool,
    /// Processes the device depends on may be stopped, changed or restarted.
    pub system: bool,
}

impl Policy {
    pub const OPEN: Policy = Policy {
        write: true,
        system: true,
    };
    pub const LOOK: Policy = Policy {
        write: false,
        system: false,
    };
}

struct Conn {
    policy: Policy,
    writer: Writer,
    sessions: HashMap<i32, Session>,
    /// Kept while there is a session, so that Android does not offer to
    /// close an app for being stopped.
    patience: Option<anr::Patience>,
    symbols: Symbols,
    /// What this client has written into each process, to list and undo.
    patches: HashMap<i32, PatchSet>,
    /// The value search in progress on each process.
    searches: HashMap<i32, ValueSearch>,
}

/// Serves one client until `reader` reaches end of stream.
pub fn run(mut reader: impl Read, writer: Box<dyn Write + Send>, policy: Policy) {
    let mut conn = Conn {
        policy,
        writer: Arc::new(Mutex::new(writer)),
        sessions: HashMap::new(),
        patience: None,
        symbols: Symbols::default(),
        patches: HashMap::new(),
        searches: HashMap::new(),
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
    let mut held: Vec<i32> = conn.sessions.keys().copied().collect();
    held.sort_unstable();
    if !held.is_empty() {
        android::record(format!(
            "a client's connection ended: detaching from what it held, {held:?}"
        ));
    }
}

impl Conn {
    /// What a session's events are handed to: they go to the client, and
    /// the end of a process is noted.
    fn sink(&self) -> droiddbg_core::debug::EventSink {
        let writer = Arc::clone(&self.writer);
        Box::new(move |event: Event| {
            if let Event::Exited { pid, status } = &event {
                android::record(format!(
                    "process {pid} is gone ({status:?}): its session ended"
                ));
            }
            let _ = send(&writer, &ServerMessage::Event(event), &[]);
        })
    }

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

    /// Reads target memory as the program has it: where a breakpoint's
    /// trap is in place, the code it stands in for is returned instead.
    fn read_code(&self, pid: i32, addr: u64, len: usize) -> Result<Vec<u8>, Fail> {
        let mut data = mem::read_memory(pid, addr, len)?;
        pseudo::unhide(&mut data, addr, &self.hidden_code(pid));
        Ok(data)
    }

    /// The code that breakpoint traps in `pid` stand in for, by address.
    fn hidden_code(&self, pid: i32) -> Vec<(u64, Vec<u8>)> {
        match self.sessions.get(&pid) {
            Some(session) => session.patches().unwrap_or_default(),
            None => Vec::new(),
        }
    }

    fn decompile(
        &mut self,
        pid: i32,
        addr: u64,
        mode: Option<CodeMode>,
    ) -> Result<(Reply, Vec<u8>), Fail> {
        let hidden = self.hidden_code(pid);
        let memory = mem::ProcMem::open(pid, false)?;
        let mut process = self.symbols.process(pid)?;
        if process.region_at(addr).is_none() {
            return Err(Fail(
                ErrorCode::MemoryFault,
                format!("no code at {addr:#x}"),
            ));
        }
        // A stopped thread of a Java program may show where the runtime
        // describes it, which says what compiled Java calls the runtime by.
        let threads: Vec<(i32, u64)> = self
            .sessions
            .get(&pid)
            .and_then(|session| Some((session, session.threads().ok()?)))
            .into_iter()
            .flat_map(|(session, threads)| {
                threads
                    .into_iter()
                    .filter(|thread| thread.stopped)
                    .take(MAX_HINTS)
                    .filter_map(move |thread| {
                        let regs = session.regs(thread.tid).ok()?;
                        let held = regs.values.iter().find(|r| r.name == pseudo::THREAD_HINT)?;
                        Some((thread.tid, held.value))
                    })
            })
            .collect();
        let narrow = procfs::is_32bit(pid);
        let found = pseudo::decompile(
            Arch::NATIVE,
            &memory,
            &hidden,
            &mut process,
            &threads,
            narrow,
            pseudo::Asked {
                addr,
                mode: mode.map(|mode| match mode {
                    CodeMode::Arm => arm32::Mode::Arm,
                    CodeMode::Thumb => arm32::Mode::Thumb,
                }),
            },
        )
        .map_err(|why| Fail(ErrorCode::Internal, format!("cannot decompile: {why}")))?;
        Ok((
            Reply::Pseudocode {
                entry: found.entry,
                symbol: found.symbol,
                text: found.text,
            },
            Vec::new(),
        ))
    }

    fn disassemble(
        &mut self,
        pid: i32,
        addr: u64,
        before: u32,
        count: u32,
        mode: Option<CodeMode>,
    ) -> Result<(Reply, Vec<u8>), Fail> {
        if count == 0 || count > MAX_INSTRUCTIONS || before > MAX_INSTRUCTIONS {
            return Err(Fail(
                ErrorCode::BadRequest,
                format!("instruction counts must be 1..={MAX_INSTRUCTIONS}"),
            ));
        }
        let arch = Arch::NATIVE;
        let asked = mode;
        // A 32-bit process has code of its own kind, in one of two
        // encodings. Asked for, that one; else an odd address means Thumb,
        // as it does to the processor; else what a thread stopped there
        // runs, the function's symbol says, or the bytes look like.
        let narrow = if procfs::is_32bit(pid) {
            let odd = addr & 1 == 1;
            Some(match (mode, odd) {
                (Some(CodeMode::Arm), _) => arm32::Mode::Arm,
                (Some(CodeMode::Thumb), _) | (None, true) => arm32::Mode::Thumb,
                (None, false) if self.is_thumb(pid, addr) => arm32::Mode::Thumb,
                (None, false) => arm32::Mode::Arm,
            })
        } else {
            None
        };
        let addr = match narrow {
            Some(arm32::Mode::Arm) => addr & !3,
            Some(arm32::Mode::Thumb) => addr & !1,
            None => addr,
        };
        let longest = match narrow {
            Some(_) => 4,
            None => arch.max_len() as u64,
        };
        let fault = || Fail(ErrorCode::MemoryFault, format!("no code at {addr:#x}"));

        // Look back no further than the start of the mapping: what lies
        // below it is something else, or nothing.
        let floor = self
            .symbols
            .process(pid)?
            .region_at(addr)
            .ok_or_else(fault)?
            .start;
        // In 32-bit ARM code, numbers the code uses are kept between the
        // functions, and read as instructions they are nonsense. So there
        // the look back ends where the function starts, and where no
        // function is known, in Thumb code it is not tried at all.
        let floor = match narrow {
            None => floor,
            Some(mode) => match self.symbols.process(pid)?.name(addr) {
                Some(symbol) => floor.max(addr - symbol.offset.min(addr)),
                None if mode == arm32::Mode::Thumb => addr,
                None => floor,
            },
        };
        // Variable-width code is searched for a start that lines up, which
        // costs more the further back it looks; six bytes an instruction
        // is plenty.
        let back = before as u64 * longest.min(6);
        let low = addr.saturating_sub(back).max(floor);
        let len = (addr - low) + count as u64 * longest;
        let bytes = self.read_code(pid, low, len as usize)?;
        let split = (addr - low) as usize;
        if bytes.len() <= split {
            return Err(fault());
        }

        let decoded = match narrow {
            Some(mode) => {
                let start = arm32::start_before(mode, &bytes[..split], addr, before as usize);
                let lead = &bytes[(start - low) as usize..split];
                let mut decoded: Vec<_> = arm32::decode_run(mode, lead, start, lead.len())
                    .into_iter()
                    .map(|(at, insn)| (at, insn, mode))
                    .collect();
                // Asked for one instruction set, that one is used all
                // the way; else each function is read in its own.
                let mut process = self.symbols.process(pid)?;
                decoded.extend(decode_narrow(
                    &mut process,
                    mode,
                    asked.is_none(),
                    &bytes[split..],
                    addr,
                    count as usize,
                ));
                decoded
                    .into_iter()
                    .map(|(at, insn, mode)| {
                        let code = &bytes[(at - low) as usize..];
                        (at, reread(mode, at, code, insn))
                    })
                    .collect()
            }
            None => {
                let start = disasm::start_before(arch, &bytes[..split], addr, before as usize);
                let lead = &bytes[(start - low) as usize..split];
                let mut decoded = disasm::decode_all(arch, lead, start);
                decoded.extend(disasm::decode_run(
                    arch,
                    &bytes[split..],
                    addr,
                    count as usize,
                ));
                disasm::resolve_pairs(arch, &mut decoded);
                decoded
            }
        };
        // A pointer is as wide as the process's registers.
        let pointer = if narrow.is_some() { 4 } else { 8 };

        let memory = mem::ProcMem::open(pid, false)?;
        let mut process = self.symbols.process(pid)?;
        let mut payload = Vec::new();
        let instructions = decoded
            .into_iter()
            .map(|(at, insn)| {
                let offset = (at - low) as usize;
                let end = (offset + insn.len as usize).min(bytes.len());
                payload.extend_from_slice(&bytes[offset..end]);
                let refers = insn.target.and_then(|target| match insn.takes {
                    Takes::Nothing => None,
                    Takes::Address => {
                        let mut text = [0u8; TEXT_PEEK];
                        let got = memory.read(target, &mut text).ok()?;
                        let (text, wide, cut) = strings::at(&text[..got])?;
                        Some(Refers::String { text, wide, cut })
                    }
                    Takes::Pointer => {
                        let mut word = [0u8; 8];
                        let got = memory.read(target, &mut word[..pointer]).ok()?;
                        (got == pointer).then_some(())?;
                        let addr = u64::from_le_bytes(word);
                        // A number that is no address says nothing here.
                        process.region_at(addr)?;
                        // A pointer to Thumb code is odd; the code is not.
                        let named = if narrow.is_some() { addr & !1 } else { addr };
                        Some(Refers::Pointer {
                            addr,
                            symbol: process.name(named),
                        })
                    }
                });
                let page_only = insn.text.starts_with("adrp ");
                // In a 32-bit program the stubs for calling into another
                // file have no symbols of their own, and go by what they
                // hand on to.
                let mut named = |addr: u64, goes: bool| match (narrow.is_some(), goes) {
                    (true, true) => {
                        stub_name(&mut process, &memory, addr).or_else(|| process.name(addr))
                    }
                    (true, false) => process
                        .name(addr)
                        .or_else(|| stub_name(&mut process, &memory, addr)),
                    (false, _) => process.name(addr),
                };
                let goes = matches!(insn.kind, InstructionKind::Call | InstructionKind::Jump);
                Instruction {
                    addr: at,
                    len: (end - offset) as u8,
                    text: insn.text,
                    kind: insn.kind,
                    target: insn.target,
                    symbol: named(at, false),
                    // adrp names a page, not what the code is after: the
                    // instruction that adds the rest says that.
                    target_symbol: insn
                        .target
                        .filter(|_| !page_only)
                        .and_then(|t| named(t, goes)),
                    refers,
                }
            })
            .collect();
        let mode = narrow.map(|mode| match mode {
            arm32::Mode::Arm => CodeMode::Arm,
            arm32::Mode::Thumb => CodeMode::Thumb,
        });
        Ok((Reply::Instructions { instructions, mode }, payload))
    }

    fn backtrace(&mut self, pid: i32, tid: i32, max: u32) -> Result<(Reply, Vec<u8>), Fail> {
        let regs = self.session(pid)?.regs(tid)?;
        let regions = procfs::maps(pid)?;
        let memory = mem::ProcMem::open(pid, false)?;
        let mut process = self.symbols.process(pid)?;

        let read = |addr: u64, buf: &mut [u8]| memory.read(addr, buf).ok() == Some(buf.len());
        let is_code = |addr: u64| {
            regions
                .iter()
                .any(|r| r.executable() && (r.start..r.end).contains(&addr))
        };
        if regs.arch == "arm" {
            let max = (max as usize).clamp(1, MAX_FRAMES);
            let frames = narrow_backtrace(&regs, &mut process, &read, &is_code, max);
            return Ok((Reply::Frames { frames }, Vec::new()));
        }
        let highest = regions.iter().map(|r| r.end).max().unwrap_or(u64::MAX);
        let target = unwind::Target {
            read: &read,
            is_code: &is_code,
            function_start: process.name(regs.pc).map(|s| regs.pc - s.offset),
            address_mask: match Arch::NATIVE {
                Arch::Aarch64 => unwind::address_mask(highest),
                Arch::X86_64 => u64::MAX,
            },
        };
        let max = (max as usize).clamp(1, MAX_FRAMES);
        let frames = unwind::backtrace(Arch::NATIVE, &regs, &target, max)
            .into_iter()
            .map(|frame| StackFrame {
                pc: frame.pc,
                sp: frame.sp,
                symbol: process.name(frame.pc),
                guessed: false,
            })
            .collect();
        Ok((Reply::Frames { frames }, Vec::new()))
    }

    /// The patches on `pid` that still stand, with their bytes as payload.
    fn list_patches(&mut self, pid: i32) -> Result<(Reply, Vec<u8>), Fail> {
        let Some(set) = self.patches.get_mut(&pid) else {
            return Ok((
                Reply::Patches {
                    patches: Vec::new(),
                },
                Vec::new(),
            ));
        };
        let listed = match set.list(pid) {
            Ok(listed) => listed,
            // The process is gone, and its patches with it.
            Err(droiddbg_core::Error::NoSuchProcess(_)) => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        if set.is_empty() {
            self.patches.remove(&pid);
        }
        let mut payload = Vec::new();
        let patches = listed
            .into_iter()
            .map(|(patch, original, current)| {
                payload.extend_from_slice(&original);
                payload.extend_from_slice(&current);
                patch
            })
            .collect();
        Ok((Reply::Patches { patches }, payload))
    }

    /// What the file `module` names takes from other files, and what each
    /// slot holds now.
    fn imports(&mut self, pid: i32, module: &str) -> Result<(Reply, Vec<u8>), Fail> {
        let narrow = procfs::is_32bit(pid);
        let memory = mem::ProcMem::open(pid, false)?;
        let mut process = self.symbols.process(pid)?;
        let (path, code) = code_file(&process, module)?;
        let width = if narrow { 4 } else { 8 };
        let imports = process
            .imports(code)
            .into_iter()
            .filter_map(|(slot, name)| {
                let mut word = [0u8; 8];
                (memory.read(slot, &mut word[..width]).ok()? == width).then_some(())?;
                let value = u64::from_le_bytes(word);
                // A pointer to Thumb code is odd; the code is at the even
                // address below it.
                let at = if narrow { value & !1 } else { value };
                let target_path = process
                    .region_at(at)
                    .map(|r| r.path.clone())
                    .unwrap_or_default();
                Some(ImportSlot {
                    slot,
                    value,
                    target: process.name(at),
                    target_path,
                    defined_there: process.defines(at, &name),
                    name,
                })
            })
            .collect();
        Ok((Reply::Imports { path, imports }, Vec::new()))
    }

    /// Every function of the file of `pid` whose path has `module` in it,
    /// named or not, lowest first.
    fn functions(&mut self, pid: i32, module: &str, max: u32) -> Result<(Reply, Vec<u8>), Fail> {
        let mut process = self.symbols.process(pid)?;
        let (path, code) = code_file(&process, module)?;
        let all = process.functions(code);
        let total = all.len() as u32;
        let functions = all
            .into_iter()
            .take(max as usize)
            .map(|f| FunctionInfo {
                addr: f.addr,
                len: f.len,
                name: f.name,
            })
            .collect();
        Ok((
            Reply::Functions {
                path,
                functions,
                total,
            },
            Vec::new(),
        ))
    }

    /// The native-method tables in the libraries of `pid`.
    fn native_methods(
        &mut self,
        pid: i32,
        module: Option<&str>,
        max: u32,
    ) -> Result<(Reply, Vec<u8>), Fail> {
        // The system registers its own Java's natives by the thousand; left
        // to itself the search keeps to the app's libraries.
        const SYSTEM: &[&str] = &[
            "/system/",
            "/system_ext/",
            "/apex/",
            "/vendor/",
            "/product/",
            "/odm/",
        ];
        let regions = procfs::maps(pid)?;
        let searched: Vec<_> = regions
            .iter()
            .filter(|r| match module {
                Some(module) => r.path.contains(module),
                None => {
                    let library = r.path.contains(".so") || r.path.ends_with(".apk");
                    r.path.starts_with('/')
                        && library
                        && !SYSTEM.iter().any(|dir| r.path.starts_with(dir))
                }
            })
            .cloned()
            .collect();
        let width = if procfs::is_32bit(pid) { 4 } else { 8 };
        let memory = mem::ProcMem::open(pid, false)?;
        let max = max.min(MAX_LISTED) as usize;
        let (found, truncated) = jni::find_tables(&memory, &regions, &searched, width, max);
        let mut process = self.symbols.process(pid)?;
        let methods = found
            .into_iter()
            .map(|method| {
                let path = process
                    .region_at(method.entry)
                    .map(|r| r.path.clone())
                    .unwrap_or_default();
                NativeMethodInfo {
                    entry: method.entry,
                    symbol: process.name(method.function & !1),
                    name: method.name,
                    signature: method.signature,
                    function: method.function,
                    path,
                }
            })
            .collect();
        Ok((Reply::NativeMethods { methods, truncated }, Vec::new()))
    }

    /// Compares the code mapped from files in `pid` with the files.
    fn changed_code(
        &mut self,
        pid: i32,
        module: Option<&str>,
        max: u32,
    ) -> Result<(Reply, Vec<u8>), Fail> {
        let regions = procfs::maps(pid)?;
        // What this daemon wrote itself is marked as such.
        let ours: Vec<(u64, u64)> = self
            .patches
            .get_mut(&pid)
            .and_then(|set| set.list(pid).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|(patch, ..)| (patch.addr, patch.addr + patch.len as u64))
            .collect();
        let max = max.min(MAX_LISTED) as usize;
        let mut compared = Vec::new();
        let mut changes = Vec::new();
        let mut unfiled = Vec::new();
        let mut unreadable: Vec<String> = Vec::new();
        let mut payload = Vec::new();
        let mut truncated = false;
        for region in regions.iter().filter(|r| r.executable()) {
            if module.is_some_and(|module| !region.path.contains(module)) {
                continue;
            }
            if !changed::is_readable_file(&region.path) {
                if !changed::is_kernel_code(&region.path) {
                    unfiled.push(region.clone());
                }
                continue;
            }
            let Ok(file) = changed::read_file(pid, &region.path, region.offset, region.len())
            else {
                if !unreadable.contains(&region.path) {
                    unreadable.push(region.path.clone());
                }
                continue;
            };
            let Ok(now) = self.read_code(pid, region.start, file.len()) else {
                continue;
            };
            let found = changed::differences(&file, &now);
            let differing: u64 = found.iter().map(|d| d.len() as u64).sum();
            let size = file.len().min(now.len()) as u64;
            compared.push(ComparedCode {
                path: region.path.clone(),
                start: region.start,
                compared: size,
                differing,
            });
            // Code that mostly differs was not hooked but replaced: the
            // mapping says so as a whole.
            if differing * 4 > size {
                continue;
            }
            for stretch in found {
                if changes.len() >= max {
                    truncated = true;
                    break;
                }
                let addr = region.start + stretch.start as u64;
                let end = region.start + stretch.end as u64;
                changes.push(CodeChange {
                    addr,
                    len: stretch.len() as u32,
                    path: region.path.clone(),
                    file_offset: region.offset + stretch.start as u64,
                    ours: ours.iter().any(|&(from, to)| from < end && addr < to),
                });
                payload.extend_from_slice(&file[stretch.clone()]);
                payload.extend_from_slice(&now[stretch]);
            }
        }
        Ok((
            Reply::ChangedCode {
                compared,
                changes,
                unfiled,
                unreadable,
                truncated,
            },
            payload,
        ))
    }

    /// Where the value search on `pid` stands, listing its first `max` places.
    fn search_state(&self, pid: i32, max: u32) -> Result<(Reply, Vec<u8>), Fail> {
        let search = self.searches.get(&pid).ok_or_else(|| {
            Fail(
                ErrorCode::BadRequest,
                format!("no value search on {pid}; start one with scan_new"),
            )
        })?;
        let listed = search.len().min(max.min(MAX_LISTED) as usize);
        Ok((
            Reply::ScanSet {
                count: search.len() as u64,
                addrs: search.addrs[..listed].to_vec(),
                width: search.width as u8,
                truncated: search.truncated,
            },
            search.values[..listed * search.width].to_vec(),
        ))
    }

    /// Whether this client's policy lets `cmd` through.
    fn permitted(&self, cmd: &Command) -> Result<(), Fail> {
        let denied = |what: String| Err(Fail(ErrorCode::PermissionDenied, what));
        let pid = match cmd {
            // A signal that is dropped changes what the program goes on
            // to do, as much as a register that is set does.
            Command::WriteMem { pid, .. }
            | Command::SetReg { pid, .. }
            | Command::DropSignal { pid } => {
                if !self.policy.write {
                    return denied(
                        "this connection may look but not change: writing is switched off \
                         on the device"
                            .into(),
                    );
                }
                *pid
            }
            Command::SetBreakpoint { pid, rule, .. } if rule.changes() => {
                if !self.policy.write {
                    return denied(
                        "this connection may look but not change: a breakpoint that changes \
                         registers is a hook, and writing is switched off on the device"
                            .into(),
                    );
                }
                *pid
            }
            Command::Attach { pid } => *pid,
            Command::Launch { package } => {
                if !self.policy.system && guard::KEPT_PACKAGES.contains(&package.as_str()) {
                    return denied(format!(
                        "{package} is not restarted over this connection: the device, or \
                         access to it, depends on it"
                    ));
                }
                return Ok(());
            }
            _ => return Ok(()),
        };
        if self.policy.system {
            return Ok(());
        }
        match guard::kept(&procfs::list_processes()?, pid) {
            Some(why) => denied(format!(
                "process {pid} is left alone over this connection: {why}"
            )),
            None => Ok(()),
        }
    }

    /// Whether the 32-bit ARM code at `addr` in `pid` is Thumb: what a
    /// thread stopped right there runs, else what the symbol of its
    /// function says, else what the bytes look like.
    fn is_thumb(&mut self, pid: i32, addr: u64) -> bool {
        const CPSR_THUMB: u64 = 1 << 5;
        if let Some(session) = self.sessions.get(&pid) {
            let stopped = session.threads().unwrap_or_default();
            for thread in stopped.iter().filter(|t| t.stopped).take(256) {
                let Ok(regs) = session.regs(thread.tid) else {
                    continue;
                };
                if regs.pc == addr {
                    let cpsr = regs.values.iter().find(|r| r.name == "cpsr");
                    return cpsr.is_some_and(|r| r.value & CPSR_THUMB != 0);
                }
            }
        }
        let by_symbol = self
            .symbols
            .process(pid)
            .ok()
            .and_then(|mut process| process.thumb_at(addr));
        if let Some(thumb) = by_symbol {
            return thumb;
        }
        let code = self.read_code(pid, addr & !3, 16).unwrap_or_default();
        arm32::guess(&code) == arm32::Mode::Thumb
    }

    /// A code address as the debug session wants it: for a 32-bit ARM
    /// process, with the lowest bit saying whether the code is Thumb.
    fn code_address(&mut self, pid: i32, addr: u64) -> u64 {
        if !procfs::is_32bit(pid) || addr & 1 == 1 {
            return addr;
        }
        addr | self.is_thumb(pid, addr) as u64
    }

    fn dispatch(&mut self, cmd: Command, payload: &[u8]) -> Result<(Reply, Vec<u8>), Fail> {
        self.permitted(&cmd)?;
        let result = self.execute(cmd.clone(), payload);
        // A session whose process is gone is of no further use.
        if let Err(Fail(ErrorCode::NotAttached, why)) = &result {
            if let Some(pid) = target_pid(&cmd) {
                if self.sessions.remove(&pid).is_some() {
                    android::record(format!("the session on process {pid} was given up: {why}"));
                }
            }
        }
        if self.sessions.is_empty() {
            self.patience = None;
        } else if self.patience.is_none() {
            self.patience = Some(anr::Patience::start());
        }
        anr::holding(self.sessions.keys().copied());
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
                let data = self.read_code(pid, addr, len as usize)?;
                Ok((Reply::Data { addr }, data))
            }
            Command::WriteMem { pid, addr } => {
                if payload.is_empty() {
                    return Err(Fail(ErrorCode::BadRequest, "nothing to write".into()));
                }
                // What is there now is what a revert brings back. Memory
                // that cannot be read can still be written, just not undone.
                let old = self.read_code(pid, addr, payload.len()).ok();
                let len = mem::write_memory(pid, addr, payload)?;
                if let Some(old) = old {
                    let changed = len.min(old.len());
                    self.patches
                        .entry(pid)
                        .or_default()
                        .record(addr, &old[..changed]);
                }
                plain(Reply::Written { len: len as u32 })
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
            Command::FindSignature {
                pid,
                start,
                end,
                writable_only,
                max_matches,
            } => {
                let signature = Signature::from_payload(payload)
                    .map_err(|why| Fail(ErrorCode::BadRequest, why))?;
                let within = match (start, end) {
                    (None, None) => None,
                    (from, to) => Some((from.unwrap_or(0), to.unwrap_or(u64::MAX))),
                };
                let opts = ScanOptions {
                    writable_only,
                    max_matches: max_matches.min(MAX_LISTED) as usize,
                };
                let found = scan_signature(pid, &signature.pattern, &signature.mask, within, opts)?;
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
                let session = Session::attach(pid, self.sink())?;
                let threads = session.threads()?;
                self.sessions.insert(pid, session);
                android::record(format!(
                    "attached to process {pid}, {} threads",
                    threads.len()
                ));
                plain(Reply::Threads { threads })
            }
            Command::Launch { package } => {
                let session = launch::launch(&package, self.sink())
                    .map_err(|why| Fail(ErrorCode::BadRequest, why))?;
                let pid = session.pid();
                let threads = session.threads()?;
                self.sessions.insert(pid, session);
                android::record(format!("started {package} as process {pid}, attached"));
                plain(Reply::Launched { pid, threads })
            }
            Command::Detach { pid } => {
                let session = self.sessions.remove(&pid).ok_or_else(|| {
                    Fail(ErrorCode::NotAttached, format!("not attached to {pid}"))
                })?;
                // The process may already be gone; either way we are detached.
                let _ = session.detach();
                android::record(format!("detached from process {pid}: the client asked"));
                plain(Reply::Done {})
            }
            Command::Threads { pid } => plain(Reply::Threads {
                threads: self.session(pid)?.threads()?,
            }),
            Command::Regs { pid, tid } => plain(Reply::Regs {
                regs: self.session(pid)?.regs(tid)?,
            }),
            Command::SetReg {
                pid,
                tid,
                name,
                value,
            } => plain(Reply::Regs {
                regs: self.session(pid)?.set_reg(tid, &name, value)?,
            }),
            Command::Backtrace { pid, tid, max } => self.backtrace(pid, tid, max),
            Command::SetWatchpoint {
                pid,
                addr,
                len,
                access,
            } => plain(Reply::Watchpoints {
                watchpoints: self
                    .session(pid)?
                    .set_watchpoint(Watchpoint { addr, len, access })?,
            }),
            Command::RemoveWatchpoint { pid, addr } => plain(Reply::Watchpoints {
                watchpoints: self.session(pid)?.remove_watchpoint(addr)?,
            }),
            Command::Watchpoints { pid } => plain(Reply::Watchpoints {
                watchpoints: self.session(pid)?.watchpoints()?,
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
            Command::StepOver { pid, tid } => match self.session(pid)?.step_over(tid)? {
                Some(stop) => plain(Reply::Stopped { stop }),
                None => plain(Reply::Done {}),
            },
            Command::StepOut { pid, tid } => {
                let pc = self.session(pid)?.regs(tid)?.pc;
                let at_entry = self
                    .symbols
                    .process(pid)
                    .is_ok_and(|mut process| process.name(pc).is_some_and(|s| s.offset == 0));
                self.session(pid)?.step_out(tid, at_entry)?;
                plain(Reply::Done {})
            }
            Command::RunTo { pid, addr } => {
                self.session(pid)?;
                let addr = self.code_address(pid, addr);
                self.session(pid)?.run_to(addr)?;
                plain(Reply::Done {})
            }
            Command::SetBreakpoint { pid, addr, rule } => {
                self.session(pid)?;
                let addr = self.code_address(pid, addr);
                plain(breakpoints(self.session(pid)?.set_rule(addr, rule)?))
            }
            Command::RemoveBreakpoint { pid, addr } => {
                let session = self.session(pid)?;
                session.remove_breakpoint(addr)?;
                plain(breakpoints(session.breakpoint_details()?))
            }
            Command::Breakpoints { pid } => {
                plain(breakpoints(self.session(pid)?.breakpoint_details()?))
            }
            Command::Signals { pid, stop } => plain(Reply::Signals {
                stop: self.session(pid)?.signals(stop)?,
            }),
            Command::DropSignal { pid } => {
                self.session(pid)?.drop_signal()?;
                plain(Reply::Done {})
            }
            Command::Disasm {
                pid,
                addr,
                before,
                count,
                mode,
            } => self.disassemble(pid, addr, before, count, mode),
            Command::Symbolize { pid, addrs } => {
                if addrs.len() > MAX_NAMES {
                    return Err(Fail(
                        ErrorCode::BadRequest,
                        format!("at most {MAX_NAMES} addresses per request"),
                    ));
                }
                let mut process = self.symbols.process(pid)?;
                plain(Reply::Names {
                    names: addrs.iter().map(|&a| process.name(a)).collect(),
                    images: addrs.iter().map(|&a| process.image(a)).collect(),
                })
            }
            Command::FindSymbols {
                pid,
                query,
                max,
                only,
            } => {
                let max = (max as usize).min(MAX_NAMES);
                let (symbols, truncated) = self.symbols.process(pid)?.find(&query, max, only);
                plain(Reply::Symbols { symbols, truncated })
            }
            Command::Strings {
                pid,
                addr,
                len,
                min_len,
                query,
                max,
            } => {
                let opts = strings::Options {
                    min_len: min_len as usize,
                    query: &query,
                    max: max.clamp(1, MAX_LISTED) as usize,
                };
                let (strings, truncated) = strings::find(pid, addr, len, &opts)?;
                plain(Reply::Strings { strings, truncated })
            }
            Command::FindRefs { pid, addr, max } => {
                let max = max.clamp(1, MAX_LISTED) as usize;
                let (found, truncated) = match procfs::is_32bit(pid) {
                    false => refs::find(pid, addr, max)?,
                    true => {
                        // An address in code is the same place whether a
                        // pointer to it says Thumb or not.
                        let code = self
                            .symbols
                            .process(pid)?
                            .region_at(addr)
                            .is_some_and(|region| region.perms.contains('x'));
                        let addr = if code { addr & !1 } else { addr };
                        refs::find_narrow(pid, addr, code, max, |at| self.is_thumb(pid, at))?
                    }
                };
                let mut process = self.symbols.process(pid)?;
                let refs = found
                    .into_iter()
                    .map(|(addr, kind)| Reference {
                        addr,
                        kind,
                        symbol: process.name(addr),
                    })
                    .collect();
                plain(Reply::Refs { refs, truncated })
            }
            Command::Patches { pid } => self.list_patches(pid),
            Command::ChangedCode { pid, module, max } => {
                self.changed_code(pid, module.as_deref(), max)
            }
            Command::Imports { pid, module } => self.imports(pid, &module),
            Command::Functions { pid, module, max } => {
                self.functions(pid, &module, max.min(MAX_LISTED))
            }
            Command::NativeMethods { pid, module, max } => {
                self.native_methods(pid, module.as_deref(), max)
            }
            Command::RevertPatch { pid, addr } => {
                if let Some(set) = self.patches.get_mut(&pid) {
                    let undone = set.revert(pid, addr)?;
                    if undone == 0 && addr.is_some() {
                        return Err(Fail(
                            ErrorCode::BadRequest,
                            format!("no patch at {:#x}", addr.unwrap_or(0)),
                        ));
                    }
                } else if let Some(addr) = addr {
                    return Err(Fail(
                        ErrorCode::BadRequest,
                        format!("no patch at {addr:#x}"),
                    ));
                }
                self.list_patches(pid)
            }
            Command::ScanNew {
                pid,
                kind,
                writable_only,
                max,
            } => {
                // The old search's memory is given back before the new
                // one takes its own.
                self.searches.remove(&pid);
                let search = ValueSearch::start(pid, payload, kind, writable_only)?;
                self.searches.insert(pid, search);
                self.search_state(pid, max)
            }
            Command::ScanRefine { pid, filter, max } => {
                let search = self.searches.get_mut(&pid).ok_or_else(|| {
                    Fail(
                        ErrorCode::BadRequest,
                        format!("no value search on {pid}; start one with scan_new"),
                    )
                })?;
                search.refine(pid, filter, payload)?;
                self.search_state(pid, max)
            }
            Command::ScanClear { pid } => {
                self.searches.remove(&pid);
                plain(Reply::Done {})
            }
            Command::TraceSyscalls { pid, enabled, only } => {
                self.session(pid)?.trace_syscalls(enabled, only)?;
                plain(Reply::Done {})
            }
            Command::Decompile { pid, addr, mode } => self.decompile(pid, addr, mode),
            Command::Diagnostics { pid } => {
                let followed = pid
                    .and_then(|pid| self.sessions.get(&pid))
                    .and_then(|session| session.followed().ok())
                    .unwrap_or_default();
                plain(Reply::Diagnostics {
                    patience: anr::report(),
                    followed,
                })
            }
        }
    }
}

/// How many frames are looked for on the stack once the tables give out.
const GUESSED_FRAMES: usize = 8;

/// The calls a stopped 32-bit ARM thread is inside. Each library's own
/// table leads from a function to its caller, exactly. Where there is no
/// table, as in code compiled from Java, what remains of the stack is
/// searched for return addresses, and those frames are marked as guessed.
fn narrow_backtrace(
    regs: &Registers,
    process: &mut Process,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
    is_code: &dyn Fn(u64) -> bool,
    max: usize,
) -> Vec<StackFrame> {
    let mut now = [0u32; 16];
    for register in &regs.values {
        let index = match register.name.as_str() {
            "sp" => Some(13),
            "lr" => Some(14),
            "pc" => Some(15),
            name => name.strip_prefix('r').and_then(|n| n.parse().ok()),
        };
        if let Some(slot) = index.and_then(|i: usize| now.get_mut(i)) {
            *slot = register.value as u32;
        }
    }
    let frame = |process: &mut Process, pc: u64, sp: u64, guessed| StackFrame {
        pc,
        sp,
        symbol: process.name(pc),
        guessed,
    };
    let thumb = regs
        .values
        .iter()
        .any(|r| r.name == "cpsr" && r.value & 0x20 != 0);
    let mode = if thumb {
        arm32::Mode::Thumb
    } else {
        arm32::Mode::Arm
    };
    let mut frames = vec![frame(process, regs.pc, regs.sp, false)];
    let mut known_lr = true;
    let mut ended = false;
    while frames.len() < max {
        let (pc, sp) = (now[15] as u64 & !1, now[13]);
        let innermost = frames.len() == 1;
        let found = if innermost {
            leave_innermost(process, read, is_code, &mut now, mode)
        } else {
            // A return address is just past the call; the call is what
            // belongs to the calling function.
            let inside = pc.saturating_sub(2);
            match process.unwind_table(inside) {
                Some((table, len)) => ehabi::caller(read, &mut now, table, len, inside),
                None => ehabi::Found::Nothing,
            }
        };
        // The outermost function of a thread has no caller, and its
        // table says so: nothing is left to look for.
        if found == ehabi::Found::Outermost {
            ended = true;
            break;
        }
        let stepped = found == ehabi::Found::Caller;
        let caller = now[15] as u64 & !1;
        let moved = now[13] > sp || (innermost && now[13] == sp && caller != pc);
        if !stepped || caller == 0 || !is_code(caller) || !moved {
            // The registers are the last frame's still when the table
            // had nothing; a step that led nowhere has spoiled them.
            known_lr = !stepped && innermost;
            now[15] = pc as u32;
            now[13] = sp;
            break;
        }
        frames.push(frame(process, caller, now[13] as u64, false));
    }
    if !ended && frames.len() < max {
        let lr = if known_lr { now[14] as u64 } else { 0 };
        let most = (frames.len() + GUESSED_FRAMES).min(max) - frames.len() + 1;
        // A call that names the function it goes to was not made by
        // anything running in another one. Calls that go by way of a
        // table between libraries, or through a register, say nothing.
        let mut fits = |inside: u64, to: u64| {
            if process.name(to).map_or(true, |called| called.offset != 0) {
                return true;
            }
            process
                .name(inside)
                .map_or(true, |here| inside - here.offset.min(inside) == to)
        };
        let (pc, sp) = (now[15] as u64, now[13] as u64);
        let guessed = arm32::backtrace(pc, sp, lr, read, is_code, &mut fits, most);
        for (pc, sp) in guessed.into_iter().skip(1) {
            frames.push(frame(process, pc, sp, true));
        }
    }
    frames
}

/// Reads up to `count` instructions of 32-bit ARM code from `bytes`, which
/// start at `addr`, and says for each which instruction set it was read
/// in: `mode` to begin with. With `follow`, where a function starts that
/// its symbol says is in the other set, reading goes on in that one; a
/// library's own helpers are often ARM code among Thumb functions.
fn decode_narrow(
    process: &mut Process,
    mode: arm32::Mode,
    follow: bool,
    bytes: &[u8],
    addr: u64,
    count: usize,
) -> Vec<(u64, disasm::Decoded, arm32::Mode)> {
    let mut out = Vec::with_capacity(count);
    let (mut from, mut mode) = (addr, mode);
    while out.len() < count {
        let Some(rest) = bytes.get((from - addr) as usize..) else {
            break;
        };
        let run = arm32::decode_run(mode, rest, from, count - out.len());
        if run.is_empty() {
            break;
        }
        // The first is where reading was told to start, or a function's
        // start found the time before.
        let turn = follow
            .then(|| {
                run.iter().skip(1).find_map(|(at, insn)| {
                    (*at..*at + insn.len as u64)
                        .step_by(2)
                        .find(|start| starts_in_other(process, *start, mode))
                })
            })
            .flatten();
        let Some(turn) = turn else {
            out.extend(run.into_iter().map(|(at, insn)| (at, insn, mode)));
            break;
        };
        // What lay across the start was no instruction.
        out.extend(
            run.into_iter()
                .take_while(|(at, insn)| at + insn.len as u64 <= turn)
                .map(|(at, insn)| (at, insn, mode)),
        );
        from = turn;
        mode = match mode {
            arm32::Mode::Arm => arm32::Mode::Thumb,
            arm32::Mode::Thumb => arm32::Mode::Arm,
        };
    }
    out
}

/// Whether a function starts at exactly `addr` whose symbol says it is in
/// the instruction set that `mode` is not.
fn starts_in_other(process: &mut Process, addr: u64, mode: arm32::Mode) -> bool {
    let thumb = mode == arm32::Mode::Thumb;
    process.thumb_at(addr) == Some(!thumb)
        && process
            .name_as_stored(addr)
            .is_some_and(|symbol| symbol.offset == 0)
}

/// `insn`, read from the start of `code` at `addr`, with its text as the
/// decompiler's description of the processor has it, where the
/// disassembler's own is not to be relied on.
fn reread(mode: arm32::Mode, addr: u64, code: &[u8], mut insn: disasm::Decoded) -> disasm::Decoded {
    if !arm32::doubtful(mode, code, &insn) {
        return insn;
    }
    match pseudo::reread(mode, addr, code) {
        // Of another length, it would put what follows out of step.
        Some((text, len)) if len == insn.len as usize => {
            insn.text = text;
            if insn.kind == InstructionKind::Invalid {
                insn.kind = InstructionKind::Other;
            }
            insn
        }
        _ => insn,
    }
}

/// What the stub at `addr` in a 32-bit program goes by, if code there is
/// one a linker made for calling a function of another file: that
/// function's name, marked as the stub for it.
fn stub_name(process: &mut Process, memory: &mem::ProcMem, addr: u64) -> Option<SymbolRef> {
    let mut code = [0u8; 20];
    let got = memory.read(addr, &mut code).ok()?;
    let slot = arm32::stub_slot(&code[..got], addr)?;
    let mut word = [0u8; 4];
    (memory.read(slot, &mut word).ok()? == 4).then_some(())?;
    // A pointer to Thumb code is odd; the code is not.
    let to = u32::from_le_bytes(word) as u64 & !1;
    let target = process.name(to).filter(|symbol| symbol.offset == 0)?;
    let path = &process.region_at(addr)?.path;
    Some(SymbolRef {
        module: path.rsplit('/').next().unwrap_or(path).to_string(),
        name: format!("{}@plt", target.name),
        offset: 0,
    })
}

/// How far into a function its first instructions are still read through.
const START_REACH: u64 = 64;

/// Takes `now`, the registers of a thread where it stopped, to those of
/// the function that called the one it is in.
///
/// A table describes a function as it is once it has saved what it means
/// to save, and for those written by hand, as the ones that make system
/// calls are, it often says nothing of what they put on the stack. So
/// near a function's start its instructions are read as well, and where
/// the two disagree the instructions are believed.
fn leave_innermost(
    process: &mut Process,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
    is_code: &dyn Fn(u64) -> bool,
    now: &mut [u32; 16],
    mode: arm32::Mode,
) -> ehabi::Found {
    let pc = now[15] as u64 & !1;
    let mut by_table = *now;
    let table = match process.unwind_table(pc) {
        Some((table, len)) => ehabi::caller(read, &mut by_table, table, len, pc),
        None => ehabi::Found::Nothing,
    };
    let mut by_reading = || {
        let start = process.name(pc).filter(|s| s.offset <= START_REACH)?;
        let mut code = vec![0u8; start.offset as usize];
        if !code.is_empty() && !read(pc - start.offset, &mut code) {
            return None;
        }
        let saved = arm32::saved_at_start(mode, &code)?;
        let mut then = *now;
        for (index, register) in saved.iter().enumerate() {
            if let Some(register) = register {
                let mut word = [0u8; 4];
                if !read(now[13] as u64 + 4 * index as u64, &mut word) {
                    return None;
                }
                then[*register] = u32::from_le_bytes(word);
            }
        }
        then[13] = now[13].checked_add(4 * saved.len() as u32)?;
        then[15] = then[14];
        let back = then[15] as u64;
        (is_code(back & !1) && arm32::follows_call(back, read)).then_some(then)
    };
    let agrees = |then: &[u32; 16]| table == ehabi::Found::Caller && by_table[13] == then[13];
    match by_reading() {
        Some(then) if !agrees(&then) => {
            *now = then;
            ehabi::Found::Caller
        }
        _ => {
            if table == ehabi::Found::Caller {
                *now = by_table;
            }
            table
        }
    }
}

/// The answer that lists a session's breakpoints: their addresses, as
/// every client reads them, and what there is to say of each.
fn breakpoints(details: Vec<BreakpointInfo>) -> Reply {
    Reply::Breakpoints {
        addrs: details.iter().map(|b| b.addr).collect(),
        details,
    }
}

/// The one mapped file whose path has `module` in it, and where in memory
/// the copy of it that runs, the one with code in it, has its code.
fn code_file(process: &Process, module: &str) -> Result<(String, u64), Fail> {
    let mut paths: Vec<&str> = process
        .regions()
        .iter()
        .filter(|r| r.path.starts_with('/') && r.path.contains(module))
        .map(|r| r.path.as_str())
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let path = match paths.as_slice() {
        [one] => one.to_string(),
        [] => {
            return Err(Fail(
                ErrorCode::BadRequest,
                format!("no mapped file has {module} in its path"),
            ))
        }
        many => {
            return Err(Fail(
                ErrorCode::BadRequest,
                format!(
                    "{} files have {module} in their path: {}",
                    many.len(),
                    many.join(", ")
                ),
            ))
        }
    };
    let code = process
        .regions()
        .iter()
        .find(|r| r.path == path && r.executable())
        .map(|r| r.start);
    match code {
        Some(code) => Ok((path, code)),
        None => Err(Fail(
            ErrorCode::BadRequest,
            format!("{path} is mapped, but none of it as code"),
        )),
    }
}

fn target_pid(cmd: &Command) -> Option<i32> {
    match *cmd {
        Command::Threads { pid }
        | Command::Regs { pid, .. }
        | Command::SetReg { pid, .. }
        | Command::Backtrace { pid, .. }
        | Command::SetWatchpoint { pid, .. }
        | Command::RemoveWatchpoint { pid, .. }
        | Command::Watchpoints { pid }
        | Command::Interrupt { pid }
        | Command::Continue { pid }
        | Command::Step { pid, .. }
        | Command::StepOver { pid, .. }
        | Command::StepOut { pid, .. }
        | Command::RunTo { pid, .. }
        | Command::SetBreakpoint { pid, .. }
        | Command::RemoveBreakpoint { pid, .. }
        | Command::TraceSyscalls { pid, .. }
        | Command::Signals { pid, .. }
        | Command::DropSignal { pid }
        | Command::Breakpoints { pid } => Some(pid),
        _ => None,
    }
}
