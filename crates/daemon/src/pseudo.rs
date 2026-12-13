//! A function of the target read back as C.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::OnceLock;

use droiddbg_core::arm32;
use droiddbg_core::art::{self, Art, Thing};
use droiddbg_core::disasm::{self, Arch, Takes};
use droiddbg_core::mem::ProcMem;
use droiddbg_core::strings;
use droiddbg_core::symbols::{demangle, Process};
use droiddbg_decomp::Target;
use droiddbg_proto::{InstructionKind, SymbolRef};

/// How much memory is read to see whether a number is the address of a text.
const TEXT_PEEK: usize = 400;
/// How many instructions of a function are read to see whether all it does
/// is jump on to another.
const STUB: usize = 4;

/// What stands in for its thread where compiled Java code is read: an
/// address no memory is at. Such code keeps one register for the thread
/// it runs on, and calls into the runtime through addresses kept there.
const THREAD: u64 = 0xffff_fffe_0000_0000;
/// How much of the runtime's description of a thread is looked at.
const THREAD_LEN: u64 = 0x2000;
/// How much of the top of a thread's own storage is searched for the
/// address of that description.
const STORAGE: u64 = 0x1_0000;
/// The register compiled Java code keeps for its thread, as the decompiler
/// names it. On x86-64 it is the base of a segment.
fn thread_register(arch: Arch) -> &'static str {
    match arch {
        Arch::Aarch64 => "x19",
        Arch::X86_64 => "GS_OFFSET",
    }
}

/// The register in which a thread of a Java program may hold the address
/// of the runtime's description of itself, as the kernel names it.
#[cfg(target_arch = "aarch64")]
pub const THREAD_HINT: &str = "x19";
#[cfg(target_arch = "x86_64")]
pub const THREAD_HINT: &str = "gs_base";

/// Whether the file mapped under `path` is Java code compiled for the
/// processor: before the program ran, or by the runtime while it does.
fn is_compiled_java(path: &str) -> bool {
    path.ends_with(".odex") || path.ends_with(".oat") || path.contains("jit-")
}

pub struct Pseudocode {
    pub entry: u64,
    pub symbol: Option<SymbolRef>,
    pub text: String,
}

/// Puts back, in `data` read from `addr`, the code that breakpoint traps
/// stand in for.
pub fn unhide(data: &mut [u8], addr: u64, hidden: &[(u64, Vec<u8>)]) {
    for (at, original) in hidden {
        for (i, byte) in original.iter().enumerate() {
            let slot = (at + i as u64)
                .checked_sub(addr)
                .and_then(|offset| data.get_mut(offset as usize));
            if let Some(slot) = slot {
                *slot = *byte;
            }
        }
    }
}

struct Live<'a, 'p> {
    arch: Arch,
    /// Whether the target is a 32-bit ARM program, whatever the machine:
    /// its addresses are four bytes wide and its code is not `arch`'s.
    narrow: bool,
    memory: &'a ProcMem,
    hidden: &'a [(u64, Vec<u8>)],
    process: &'a mut Process<'p>,
    /// The names by which the file being read takes things from other
    /// files, by the address the loader found for each.
    imports: HashMap<u64, String>,
    /// What the Android runtime keeps of a Java program in the target.
    art: Art<'a, ProcMem>,
    /// The addresses of its own code the runtime keeps for each thread to
    /// call it by, by how far into its description of the thread they are.
    /// Empty where the function being read is not compiled Java.
    thread: BTreeMap<u64, u64>,
    /// What the runtime has filled in for the compiled Java being read,
    /// as first and last address of each stretch.
    filled: Vec<(u64, u64)>,
}

impl Live<'_, '_> {
    fn pointer_at(&mut self, addr: u64) -> Option<u64> {
        if self.narrow {
            let mut word = [0u8; 4];
            return (self.read(addr, &mut word) == 4).then(|| u32::from_le_bytes(word) as u64);
        }
        let mut word = [0u8; 8];
        (self.read(addr, &mut word) == 8).then(|| u64::from_le_bytes(word))
    }

    /// The address of the function a pointer to code leads to. In a 32-bit
    /// ARM program the lowest bit of such a pointer says which instruction
    /// set the function is in, and is no part of where it is.
    fn code_at(&self, pointer: u64) -> u64 {
        match self.narrow {
            true => pointer & !1,
            false => pointer,
        }
    }

    /// The name of the symbol that starts at exactly `addr`.
    fn symbol_at(&mut self, addr: u64) -> Option<String> {
        // What the function's own file imports goes by the name it asked for.
        self.stored_at(addr).map(|name| demangle(&name))
    }

    /// As [`Live::symbol_at`], with the name as the file it is from has it.
    fn stored_at(&mut self, addr: u64) -> Option<String> {
        if let Some(name) = self.imports.get(&addr) {
            return Some(name.clone());
        }
        let symbol = self.process.name_as_stored(addr)?;
        (symbol.offset == 0).then_some(symbol.name)
    }

    /// Where the code at `addr` goes, if it is a stub that only jumps on:
    /// the entries through which a library calls into another are.
    fn stub_target(&mut self, addr: u64) -> Option<u64> {
        let arch = self.arch;
        let mut code = [0u8; 32];
        let got = self.read(addr, &mut code);
        if self.narrow {
            let slot = arm32::stub_slot(&code[..got], addr)?;
            return self.pointer_at(slot).map(|to| self.code_at(to));
        }
        let mut run = disasm::decode_run(arch, &code[..got], addr, STUB);
        disasm::resolve_pairs(arch, &mut run);
        let mut slot = None;
        for (_, insn) in run {
            let pointer = (insn.takes == Takes::Pointer)
                .then_some(insn.target)
                .flatten();
            match insn.kind {
                InstructionKind::Other => slot = slot.or(pointer),
                InstructionKind::Jump => {
                    return match slot.or(pointer) {
                        Some(slot) => self.pointer_at(slot),
                        None => insn.target,
                    };
                }
                _ => return None,
            }
        }
        None
    }

    /// What a number in the C text stands for, if it is the address of a
    /// named thing or of a text.
    fn literal(&mut self, value: u64) -> Option<String> {
        if value == THREAD && !self.thread.is_empty() {
            return Some("thread".into());
        }
        let region = self.process.region_at(value)?;
        let (writable, executable) = (region.writable(), region.executable());
        let named = match executable {
            true => self.code_at(value),
            false => value,
        };
        if let Some(name) = self.symbol_at(named) {
            return Some(format!("&{}", in_code(&name)));
        }
        match self.art.thing(value) {
            Some(Thing::Class(name)) => return Some(format!("{name}.class")),
            Some(Thing::Method(name)) => return Some(format!("&{name}")),
            Some(Thing::Text(text, cut)) => {
                let cut = if cut { "…" } else { "" };
                return Some(format!("\"{}{cut}\"", text.escape_debug()));
            }
            None => {}
        }
        let mut peek = [0u8; TEXT_PEEK];
        let got = self.read(value, &mut peek);
        // What can be written over is a place a text may be in now, and
        // another later: the code knows it as the place.
        let text = match writable {
            true => None,
            false => strings::at(&peek[..got]),
        };
        Some(unnamed(value, executable, text))
    }

    /// Replaces the addresses written out in `text` by what is there.
    fn annotate(&mut self, text: &str) -> String {
        let text = self.name_globals(&plain_field_calls(text));
        let text = &name_java_calls(&text, |method| self.art.method(method));
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut pos = 0;
        while let Some(found) = text[pos..].find("0x") {
            let start = pos + found;
            let digits = bytes[start + 2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            let end = start + 2 + digits;
            pos = end;
            // Part of a name such as func_0x1234 is not a number.
            let in_name =
                start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            // Small numbers are counts and offsets; no mapping starts so low.
            let most = if self.narrow { 8 } else { 16 };
            if in_name || !(5..=most).contains(&digits) || in_remark(text, start) {
                continue;
            }
            let Ok(value) = u64::from_str_radix(&text[start + 2..end], 16) else {
                continue;
            };
            if let Some(literal) = self.literal(value) {
                out.push_str(&text[copied..start]);
                out.push_str(&literal);
                copied = end;
            }
        }
        out.push_str(&text[copied..]);
        out
    }

    /// Gives the variables the decompiler names by type and address, such
    /// as `pcRam000055ad068ff450`, the symbol at that address, or the short
    /// `DAT_55ad068ff450` Ghidra itself writes for data that has none. What
    /// compiled Java keeps with its thread goes by how far into it it is.
    fn name_globals(&mut self, text: &str) -> String {
        let digits = if self.narrow { 8 } else { 16 };
        name_globals(text, digits, |addr| match addr.checked_sub(THREAD) {
            Some(offset) if offset < THREAD_LEN && !self.thread.is_empty() => {
                Some(format!("thread_0x{offset:x}"))
            }
            _ => self.symbol_at(addr).map(|name| in_code(&name)),
        })
    }
}

/// Whether what stands at `at` in the C text is part of a remark, which
/// says where in memory something is and is left as written.
fn in_remark(text: &str, at: usize) -> bool {
    match text[..at].rfind("/*") {
        Some(opened) => !text[opened..at].contains("*/"),
        None => false,
    }
}

/// How the address `value` of something without a name is written: as the
/// text there, given with whether it is wide and whether it was cut short,
/// or as Ghidra labels a place, `&DAT_` and its address for data and
/// `&LAB_` for code.
fn unnamed(value: u64, executable: bool, text: Option<(String, bool, bool)>) -> String {
    match text {
        Some((text, wide, cut)) => format!(
            "{}\"{}{}\"",
            if wide { "L" } else { "" },
            text.replace('"', "\\\""),
            if cut { "…" } else { "" }
        ),
        None if executable => format!("&LAB_{value:x}"),
        None => format!("&DAT_{value:x}"),
    }
}

/// The name of a variable as it is written in the code of a function. One
/// a function keeps for itself is known in full by the function, its
/// parameters and its own name, `f(int)::count`: in code it goes by its own
/// name alone, as it did where it was written. What guards its first
/// setting, `guard variable for f(int)::count`, is `guard_count`.
fn in_code(name: &str) -> String {
    const GUARD: &str = "guard variable for ";
    const UNNAMED: &str = "(anonymous namespace)";
    let (guard, name) = match name.strip_prefix(GUARD) {
        Some(guarded) => ("guard_", guarded),
        None => ("", name),
    };
    let own = [") const::", ")::"]
        .iter()
        .filter_map(|ends| {
            let at = name.rfind(ends)?;
            let own = &name[at + ends.len()..];
            let of_function = !name[..=at].ends_with(UNNAMED) && !own.contains(['(', ')', ' ']);
            (of_function && !own.is_empty()).then_some(own)
        })
        .min_by_key(|own| own.len());
    format!("{guard}{}", own.unwrap_or(name))
}

/// Writes a call through a field of what a pointer leads to as C does when
/// it is not being exact: `(*(*env)->FindClass)(env,name)`, as the
/// decompiler has it, reads `(*env)->FindClass(env,name)`.
fn plain_field_calls(text: &str) -> String {
    const OPEN: &str = "(*(*";
    let word = |from: &str| {
        from.bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count()
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(found) = rest.find(OPEN) {
        let (before, call) = rest.split_at(found);
        out.push_str(before);
        let plain = (|| {
            let pointer = &call[OPEN.len()..];
            let len = word(pointer);
            let field = pointer[len..].strip_prefix(")->")?;
            let named = word(field);
            let after = field[named..].strip_prefix(")(")?;
            (len > 0 && named > 0).then(|| {
                (
                    format!("(*{})->{}(", &pointer[..len], &field[..named]),
                    after,
                )
            })
        })();
        match plain {
            Some((call, after)) => {
                out.push_str(&call);
                rest = after;
            }
            None => {
                out.push_str(OPEN);
                rest = &call[OPEN.len()..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Names the calls compiled Java makes of a method the runtime describes
/// at a known address: `(*DAT_6aa30ce0)(0x6aa30cc8,text)`, which runs the
/// code that description has for the method and hands it the description,
/// reads `java.lang.StringBuilder.append(text)`. Where the decompiler
/// does not see the description handed over, the call is named all the
/// same.
fn name_java_calls(text: &str, mut method: impl FnMut(u64) -> Option<String>) -> String {
    const CALL: &str = "(*DAT_";
    const HANDS: &str = ")(";
    let hex = |from: &str| -> Option<(u64, usize)> {
        let digits = from.bytes().take_while(u8::is_ascii_hexdigit).count();
        Some((u64::from_str_radix(&from[..digits], 16).ok()?, digits))
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(found) = rest.find(CALL) {
        let (before, call) = rest.split_at(found);
        out.push_str(before);
        let named = (|| {
            let (code, digits) = hex(&call[CALL.len()..])?;
            let handed = call[CALL.len() + digits..].strip_prefix(HANDS)?;
            let described = code.checked_sub(art::METHOD_ENTRY)?;
            let name = method(described)?;
            // The description, where it is the first thing handed over,
            // is said by the name already.
            let first = handed.strip_prefix("0x").and_then(|number| {
                let (value, digits) = hex(number)?;
                let after = &number[digits..];
                match after.as_bytes().first()? {
                    b',' if value == described => Some(&after[1..]),
                    b')' if value == described => Some(after),
                    _ => None,
                }
            });
            Some((name, first.unwrap_or(handed)))
        })();
        match named {
            Some((name, after)) => {
                out.push_str(&name);
                out.push('(');
                rest = after;
            }
            None => {
                out.push_str(CALL);
                rest = &call[CALL.len()..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn name_globals(
    text: &str,
    digits_of_an_address: usize,
    mut symbol_at: impl FnMut(u64) -> Option<String>,
) -> String {
    {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut pos = 0;
        while let Some(found) = text[pos..].find("Ram") {
            let digits = pos + found + 3;
            pos = digits;
            let end = digits + digits_of_an_address;
            let Some(Ok(addr)) = text
                .get(digits..end)
                .map(|hex| u64::from_str_radix(hex, 16))
            else {
                continue;
            };
            // The letters in front say what type the decompiler took it for.
            let start = bytes[..digits - 3]
                .iter()
                .rposition(|b| !(b.is_ascii_lowercase() || *b == b'_'))
                .map_or(0, |before| before + 1);
            let whole = |at: Option<&u8>| !at.is_some_and(|b| b.is_ascii_alphanumeric());
            if start < copied
                || !whole(start.checked_sub(1).map(|i| &bytes[i]))
                || !whole(bytes.get(end))
            {
                continue;
            }
            out.push_str(&text[copied..start]);
            match symbol_at(addr) {
                Some(name) => out.push_str(&name),
                None => out.push_str(&format!("DAT_{addr:x}")),
            }
            copied = end;
            pos = end;
        }
        out.push_str(&text[copied..]);
        out
    }
}

impl Live<'_, '_> {
    /// Whether the code of the function at `addr` has a way back to its
    /// caller: a return, or a jump out of itself to something that may
    /// return in its place. Without either it can only end in a call to
    /// something that never returns, or not at all.
    fn has_a_way_back(&mut self, addr: u64) -> bool {
        let Some(len) = self.process.function_len(addr) else {
            return true;
        };
        // Code of a 32-bit ARM program is not this machine's to take apart
        // here: it is taken to return unless its name says otherwise.
        if len > MAX_SCANNED || self.narrow {
            return true;
        }
        let mut code = vec![0u8; len as usize];
        if self.read(addr, &mut code) != code.len() {
            return true;
        }
        let inside = addr..addr + len;
        disasm::decode_all(self.arch, &code, addr)
            .into_iter()
            .any(|(_, insn)| match insn.kind {
                InstructionKind::Return | InstructionKind::Invalid => true,
                InstructionKind::Jump | InstructionKind::Branch => {
                    !insn.target.is_some_and(|to| inside.contains(&to))
                        || insn.takes == Takes::Pointer
                }
                InstructionKind::Call | InstructionKind::Other => false,
            })
    }
}

/// Functions of the C library and the C++ runtime that never return.
const NEVER_RETURN: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "pthread_exit",
    "err",
    "errx",
    "__assert",
    "__assert2",
    "__assert_fail",
    "__assert_rtn",
    "__stack_chk_fail",
    "__fortify_fatal",
    "__libc_fatal",
    "__android_log_assert",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "__cxa_pure_virtual",
    "__cxa_call_unexpected",
    "_Unwind_Resume",
    "std::terminate",
    "std::unexpected",
    "std::__throw_bad_alloc",
    "std::__throw_length_error",
    "std::__throw_out_of_range",
    "std::__throw_logic_error",
    "std::__throw_bad_function_call",
    "std::__ndk1::__throw_length_error",
    "std::__ndk1::__throw_out_of_range",
    "std::__ndk1::__throw_bad_function_call",
    "core::panicking::panic",
    "core::panicking::panic_fmt",
    "core::panicking::panic_bounds_check",
    "core::option::unwrap_failed",
    "core::result::unwrap_failed",
    "std::process::exit",
    "std::process::abort",
];

/// What the kernel calls the system call of this number on this processor,
/// or a name made of the number for one it has none for.
fn syscall_name(number: u32, narrow: bool) -> String {
    let known = match narrow {
        true => syscalls::arm::Sysno::new(number as usize).map(|known| known.name()),
        false => syscalls::Sysno::new(number as usize).map(|known| known.name()),
    };
    match known {
        Some(name) => name.to_string(),
        None => format!("syscall_{number}"),
    }
}

/// The longest function whose code is read to see whether it returns.
const MAX_SCANNED: u64 = 0x1_0000;

impl Target for Live<'_, '_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        if let Some(offset) = addr.checked_sub(THREAD).filter(|o| *o < THREAD_LEN) {
            // What stands in for the thread holds what any thread's does.
            let len = buf.len().min((THREAD_LEN - offset) as usize);
            for (at, byte) in (offset..).zip(&mut buf[..len]) {
                let word = self.thread.get(&(at & !7)).copied().unwrap_or(0);
                *byte = word.to_le_bytes()[(at & 7) as usize];
            }
            return len;
        }
        let got = self.memory.read(addr, buf).unwrap_or(0);
        unhide(&mut buf[..got], addr, self.hidden);
        got
    }

    fn name(&mut self, addr: u64) -> Option<String> {
        if let Some(number) = droiddbg_decomp::syscall_number(addr) {
            return Some(syscall_name(number, self.narrow));
        }
        // A function may be asked after by a pointer to it as the code
        // holds it, which in 32-bit ARM code also says its instruction set.
        let addr = self.code_at(addr);
        if let Some(name) = self.symbol_at(addr) {
            return Some(name);
        }
        let target = self.stub_target(addr)?;
        self.symbol_at(target)
    }

    fn returns(&mut self, addr: u64) -> bool {
        if let Some(number) = droiddbg_decomp::syscall_number(addr) {
            let name = syscall_name(number, self.narrow);
            return !matches!(name.as_str(), "exit" | "exit_group");
        }
        let addr = self.code_at(addr);
        // What is called through a stub is the function it leads to.
        let addr = match self.symbol_at(addr) {
            Some(_) => addr,
            None => self.stub_target(addr).unwrap_or(addr),
        };
        match self.symbol_at(addr) {
            Some(name) if NEVER_RETURN.contains(&name.as_str()) => false,
            _ => self.has_a_way_back(addr),
        }
    }

    fn named_in_c(&mut self, addr: u64) -> bool {
        let addr = self.code_at(addr);
        let stored = match self.stored_at(addr) {
            Some(stored) => Some(stored),
            None => self
                .stub_target(addr)
                .and_then(|target| self.stored_at(target)),
        };
        // A C++ function may read `snprintf` once its name is made
        // readable, and be another function altogether.
        stored.is_some_and(|stored| demangle(&stored) == stored)
    }

    fn starts(&mut self, addr: u64) -> bool {
        let addr = self.code_at(addr);
        // The unwind table knows best where it covers the address: a name
        // may also stand for a place inside a function written by hand.
        match self.process.function_start(addr) {
            Some(start) => start == addr,
            None => self.name(addr).is_some(),
        }
    }

    fn constant(&mut self) -> Vec<(u64, u64)> {
        self.process
            .regions()
            .iter()
            .filter(|region| region.readable() && !region.writable() && region.end > region.start)
            .map(|region| (region.start, region.end - 1))
            .chain(self.thread.keys().map(|at| (THREAD + at, THREAD + at + 7)))
            .chain(self.filled.iter().copied())
            .collect()
    }

    fn held(&mut self) -> Vec<(&'static str, u64)> {
        match self.thread.is_empty() {
            true => Vec::new(),
            false => vec![(thread_register(self.arch), THREAD)],
        }
    }
}

/// Remarks the decompiler heads a function with that tell its reader
/// nothing: code it found could never run, and how it went about its work.
const NOISE: [&str; 2] = [
    "/* WARNING: Removing unreachable block",
    "/* WARNING: Restarted to delay deadcode elimination",
];

const NO_SWITCH: &str = "/* WARNING: Could not recover jumptable at";
const NO_SWITCH_WHY: &str = "Too many branches";

/// The decompiler's text without the remarks in [`NOISE`].
fn without_noise(text: &str) -> String {
    let mut kept = Vec::new();
    let mut in_noise = false;
    for line in text.lines() {
        // A function that ends by jumping where a pointer says is first
        // taken for a `switch` that cannot be made out, then said to be
        // read as the call it is: the second remark says it all.
        let no_switch = line.trim_start().starts_with(NO_SWITCH) && line.contains(NO_SWITCH_WHY);
        in_noise = in_noise || no_switch || NOISE.iter().any(|noise| line.starts_with(noise));
        if !in_noise {
            kept.push(line);
        } else if line.contains("*/") {
            in_noise = false;
        }
    }
    kept.join("\n").trim().to_string()
}

/// Where the processor descriptions are unpacked, once per run.
fn spec() -> Result<&'static PathBuf, String> {
    static SPEC: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    SPEC.get_or_init(|| {
        // The temporary directory the daemon was started with may be one
        // it cannot use; Android always has the second.
        let temp = std::env::temp_dir();
        droiddbg_decomp::spec_dir(&temp)
            .or_else(|_| droiddbg_decomp::spec_dir("/data/local/tmp".as_ref()))
            .map_err(|e| {
                format!(
                    "cannot unpack the decompiler's files into {}: {e}",
                    temp.display()
                )
            })
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// What is shown for a stub that only jumps on to the function at `to`,
/// known by the name `target` or not.
fn stub_text(target: Option<&SymbolRef>, to: u64) -> String {
    let (name, place) = match target {
        Some(target) => (
            in_code(&target.name),
            format!("{}, at {to:#x}", target.module),
        ),
        None => (format!("FUN_{to:08x}"), format!("at {to:#x}")),
    };
    format!(
        "/* A stub the linker made for calling a function of another file:\n   \
         all it does is jump on to that function. */\n\
         goto {name}; /* {place} */"
    )
}

/// The 32-bit ARM instruction at the start of `code`, which sits at `addr`,
/// as the decompiler's description of the processor reads it, and its
/// length. That description knows the instructions the disassembler does
/// not: those for vectors and floating-point numbers above all.
pub fn reread(mode: arm32::Mode, addr: u64, code: &[u8]) -> Option<(String, usize)> {
    let arch = droiddbg_decomp::Arch::Arm {
        thumb: mode == arm32::Mode::Thumb,
    };
    let (text, len) = droiddbg_decomp::disassemble(spec().ok()?, arch, addr, code)?;
    Some((spaced(&text), len))
}

/// `text` with a space after each comma, as the disassembler writes.
fn spaced(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == ',' && chars.peek().is_some_and(|next| *next != ' ') {
            out.push(' ');
        }
    }
    out
}

/// The addresses of its own code the Android runtime keeps for each thread
/// of a Java program to call it by, by how far into its description of a
/// thread each is. `hints` are threads by number, each with an address
/// that may be that of its description.
fn thread_entries(
    memory: &ProcMem,
    process: &mut Process<'_>,
    hints: &[(i32, u64)],
) -> BTreeMap<u64, u64> {
    // The functions by name that what is at `thread` holds the addresses
    // of: the runtime's description of a thread holds many, the C
    // library's record of one, which looks alike, hardly any.
    let entries = |process: &mut Process<'_>, thread: u64| {
        let mut held = vec![0u8; THREAD_LEN as usize];
        let got = memory.read(thread, &mut held).unwrap_or(0);
        let words = held[..got]
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().expect("eight bytes")));
        let found: BTreeMap<u64, u64> = (0..)
            .step_by(8)
            .zip(words)
            .filter(|(_, to)| {
                process.region_at(*to).is_some_and(is_code)
                    && process.name_as_stored(*to).is_some_and(|s| s.offset == 0)
            })
            .collect();
        (found.len() >= MIN_ENTRIES).then_some(found)
    };
    let hinted: Vec<u64> = hints
        .iter()
        .filter(|(tid, addr)| art::is_thread(memory, *addr, *tid))
        .map(|(_, addr)| art::unmarked(*addr))
        .collect();
    if let Some(found) = hinted
        .into_iter()
        .find_map(|thread| entries(process, thread))
    {
        return found;
    }
    // Android names the memory a thread has its stack and its own storage
    // in after the thread; the address is kept in that storage.
    let storage: Vec<(i32, u64, u64)> = process
        .regions()
        .iter()
        .filter_map(|region| {
            let tid = region
                .path
                .strip_prefix("[anon:stack_and_tls:")?
                .strip_suffix(']')?
                .parse()
                .ok()?;
            Some((tid, region.end - region.len().min(STORAGE), region.end))
        })
        .collect();
    for (tid, start, end) in storage {
        let mut top = vec![0u8; (end - start) as usize];
        let got = memory.read(start, &mut top).unwrap_or(0);
        let writable = |addr: u64| process.region_at(addr).is_some_and(|r| r.writable());
        let described = art::threads_among(memory, &top[..got], tid, writable);
        if let Some(found) = described
            .into_iter()
            .find_map(|thread| entries(process, thread))
        {
            return found;
        }
    }
    BTreeMap::new()
}

/// The fewest addresses of functions the runtime's description of a
/// thread holds; it holds some hundred.
const MIN_ENTRIES: usize = 32;

/// Whether what is mapped at `region` may be code to run.
fn is_code(region: &droiddbg_proto::MapRegion) -> bool {
    region.executable()
}

/// What the runtime has filled in of the methods, classes and texts the
/// compiled Java code at `entry` uses, as first and last address of each
/// stretch. Once filled in these do not change, and reading them as what
/// they hold names the methods called and the things handed to them.
fn filled_in(
    memory: &ProcMem,
    process: &mut Process<'_>,
    art: &mut Art<'_, ProcMem>,
    entry: u64,
) -> Vec<(u64, u64)> {
    let filled = process.filled(entry);
    let read = |(start, end): (u64, u64)| {
        let mut held = vec![0u8; end.saturating_sub(start).min(MAX_FILLED) as usize];
        let got = memory.read(start, &mut held).unwrap_or(0);
        held.truncate(got);
        held
    };
    let mut found: Vec<(u64, u64)> = Vec::new();
    let mut add = |start: u64, len: u64| match found.last_mut() {
        Some(last) if last.1 + 1 == start => last.1 += len,
        _ => found.push((start, start + len - 1)),
    };
    for (slot, method) in (filled.methods.0..)
        .step_by(8)
        .zip(read(filled.methods).chunks_exact(8))
    {
        let method = u64::from_le_bytes(method.try_into().expect("eight bytes"));
        if art.is_method_of_a_class(method) {
            add(slot, 8);
        }
    }
    for (slot, object) in (filled.objects.0..)
        .step_by(4)
        .zip(read(filled.objects).chunks_exact(4))
    {
        if object != [0; 4] {
            add(slot, 4);
        }
    }
    found
}

/// The most of what a file has the runtime fill in that is looked at.
const MAX_FILLED: u64 = 0x100_0000;

/// Decompiles the function `addr` lies in, as code for `arch`. `hidden` is
/// the code that breakpoint traps stand in for. `threads` are stopped
/// threads by number, each with what it holds in the register called
/// [`THREAD_HINT`].
/// What was asked for: an address in the function, and for 32-bit ARM
/// code which of its two encodings the function is in, if that was said.
pub struct Asked {
    pub addr: u64,
    pub mode: Option<arm32::Mode>,
}

pub fn decompile(
    arch: Arch,
    memory: &ProcMem,
    hidden: &[(u64, Vec<u8>)],
    process: &mut Process<'_>,
    threads: &[(i32, u64)],
    narrow: bool,
    asked: Asked,
) -> Result<Pseudocode, String> {
    let Asked { addr, mode } = asked;
    // Which instruction set a pointer to 32-bit ARM code says is not part
    // of where the code is.
    let odd = narrow && addr & 1 == 1;
    let addr = if narrow { addr & !1 } else { addr };
    // Of the starts a symbol and the unwind table give, the nearer one: a
    // stripped file's symbols are few, and far from most of its code.
    let by_symbol = process.name(addr).map(|s| addr - s.offset);
    let by_unwind = process.function_start(addr);
    let entry = by_symbol.max(by_unwind).unwrap_or(addr);
    let symbol = process.name(entry).filter(|s| s.offset == 0);
    let language = match (narrow, arch) {
        (true, _) => {
            // Who asks may say which of the two sets a function is in.
            // Otherwise its file does; where that has no name for it, an
            // odd address means Thumb, as it does in a pointer to code,
            // and failing that the code itself has to say.
            let asked = mode.map(|mode| mode == arm32::Mode::Thumb);
            let known = asked.or_else(|| process.thumb_at(entry));
            let thumb = known.or(odd.then_some(true)).unwrap_or_else(|| {
                let mut code = [0u8; 16];
                let got = memory.read(entry & !3, &mut code).unwrap_or(0);
                unhide(&mut code[..got], entry & !3, hidden);
                arm32::guess(&code[..got]) == arm32::Mode::Thumb
            });
            droiddbg_decomp::Arch::Arm { thumb }
        }
        (false, Arch::Aarch64) => droiddbg_decomp::Arch::Aarch64,
        (false, Arch::X86_64) => droiddbg_decomp::Arch::X86_64,
    };
    let slots = process.imports(entry);
    let mut art = Art::new(memory);
    // What the runtime keeps for compiled Java is laid out for 64 bits.
    let java = !narrow
        && process
            .region_at(entry)
            .is_some_and(|region| is_compiled_java(&region.path));
    let (thread, filled) = match java {
        true => (
            thread_entries(memory, process, threads),
            filled_in(memory, process, &mut art, entry),
        ),
        false => Default::default(),
    };
    let mut live = Live {
        arch,
        narrow,
        memory,
        hidden,
        process,
        imports: HashMap::new(),
        art,
        thread,
        filled,
    };
    for (slot, name) in slots {
        if let Some(found) = live.pointer_at(slot).filter(|found| *found != 0) {
            let found = live.code_at(found);
            live.imports.entry(found).or_insert(name);
        }
    }
    // A stub a linker made for calling into another file has no name of
    // its own in a 32-bit program, and read as a function it is one of the
    // name of what it calls that calls itself. What it is says more.
    let stub = match (narrow, &symbol) {
        (true, None) => live.stub_target(entry),
        _ => None,
    };
    if let Some(to) = stub {
        let target = live.process.name(to).filter(|s| s.offset == 0);
        let module = live.process.region_at(entry).map(|region| {
            let path = &region.path;
            path.rsplit('/').next().unwrap_or(path).to_string()
        });
        return Ok(Pseudocode {
            entry,
            symbol: target
                .as_ref()
                .zip(module)
                .map(|(target, module)| SymbolRef {
                    module,
                    name: format!("{}@plt", target.name),
                    offset: 0,
                }),
            text: stub_text(target.as_ref(), to),
        });
    }
    let text = droiddbg_decomp::decompile(spec()?, language, entry, &mut live)?;
    let text = live.annotate(&without_noise(&text));
    Ok(Pseudocode {
        entry,
        symbol,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        in_code, in_remark, name_globals, name_java_calls, plain_field_calls, spaced, stub_text,
        unnamed, without_noise,
    };
    use droiddbg_proto::SymbolRef;

    #[test]
    fn a_stub_is_shown_as_what_it_jumps_on_to() {
        let target = SymbolRef {
            module: "libart.so".into(),
            name: "art::Runtime::Current()".into(),
            offset: 0,
        };
        let text = stub_text(Some(&target), 0xf334_1234);
        assert!(text.starts_with("/* A stub the linker made"), "{text}");
        assert!(text.ends_with("goto art::Runtime::Current(); /* libart.so, at 0xf3341234 */"));
        let text = stub_text(None, 0x1b7_1070);
        assert!(text.ends_with("goto FUN_01b71070; /* at 0x1b71070 */"));
    }

    #[test]
    fn what_an_instruction_works_on_is_set_apart() {
        assert_eq!(
            spaced("vst1.64 {d16,d17},[r2]!"),
            "vst1.64 {d16, d17}, [r2]!"
        );
        assert_eq!(spaced("stlex r3, r2,[r0]"), "stlex r3, r2, [r0]");
        assert_eq!(spaced("nop"), "nop");
    }

    #[test]
    fn a_jump_through_a_pointer_is_remarked_on_once() {
        let text = "void f(void)\n\n{\n\
                    \x20                   /* WARNING: Could not recover jumptable at 0x1000. Too many branches */\n\
                    \x20                   /* WARNING: Treating indirect jump as call */\n\
                    \x20 (*DAT_2000)();\n  return;\n}";
        assert_eq!(
            without_noise(text),
            "void f(void)\n\n{\n\
             \x20                   /* WARNING: Treating indirect jump as call */\n\
             \x20 (*DAT_2000)();\n  return;\n}"
        );
        assert!(in_remark("a /* at 0x1000 */ b", 8));
        assert!(!in_remark("a /* at 0x1000 */ b 0x2000", 20));
    }

    #[test]
    fn an_address_without_a_name_is_a_text_or_a_label() {
        let text = Some(("Europe/Istanbul".to_string(), false, false));
        assert_eq!(unnamed(0x7345db8ab0, false, text), "\"Europe/Istanbul\"");
        assert_eq!(
            unnamed(0x10, false, Some(("say \"hi\"".into(), true, true))),
            "L\"say \\\"hi\\\"…\""
        );
        assert_eq!(unnamed(0x7345abd19e, false, None), "&DAT_7345abd19e");
        assert_eq!(unnamed(0x7345b7845c, true, None), "&LAB_7345b7845c");
    }

    #[test]
    fn a_variable_of_a_function_goes_by_its_own_name() {
        let held =
            "fb::detail::getHolder<fb::detail::JObject>(fb::detail::JObject const*)::holderField";
        assert_eq!(in_code(held), "holderField");
        assert_eq!(
            in_code(&format!("guard variable for {held}")),
            "guard_holderField"
        );
        assert_eq!(
            in_code("guard variable for fb::detail::K::get() const::cached"),
            "guard_cached"
        );
        // These belong to no function.
        for name in [
            "fb::detail::(anonymous namespace)::hidden",
            "std::__ndk1::cout",
            "environ",
            "fb::run()::{lambda()#1}::operator()",
        ] {
            assert_eq!(in_code(name), name);
        }
    }

    #[test]
    fn a_call_through_a_field_is_written_plainly() {
        let text = "  pvVar4 = (*(*env)->GetObjectField)(env,param_4,param_5);\n  \
                    (*(*ppJStack_8)->FindClass)(ppJStack_8,name);\n  \
                    (*(*(code **)(*plVar1 + 0x10)))(plVar1);\n  \
                    x = (*(*a)->b) + 1;";
        assert_eq!(
            plain_field_calls(text),
            "  pvVar4 = (*env)->GetObjectField(env,param_4,param_5);\n  \
             (*ppJStack_8)->FindClass(ppJStack_8,name);\n  \
             (*(*(code **)(*plVar1 + 0x10)))(plVar1);\n  \
             x = (*(*a)->b) + 1;"
        );
    }

    #[test]
    fn a_call_of_a_java_method_goes_by_its_name() {
        let method = |addr: u64| match addr {
            0x6aa30cc8 => Some("java.lang.StringBuilder.append".to_string()),
            0x6f51a0c8 => Some("java.lang.StringBuilder.<init>".to_string()),
            _ => None,
        };
        let text = "  uVar1 = (*DAT_6aa30ce0)(0x6aa30cc8,0x6a71d8e0);\n  \
                    (*DAT_6aa30ce0)(0x6aa30cc8);\n  \
                    (*DAT_6f51a0e0)();\n  \
                    (*DAT_6f51a0e0)(uVar1,0x10);\n  \
                    (*DAT_6aa30ce0)(0x6aa30cc9,1);\n  \
                    (*DAT_70000000)(0x6aa30cc8);";
        assert_eq!(
            name_java_calls(text, method),
            "  uVar1 = java.lang.StringBuilder.append(0x6a71d8e0);\n  \
             java.lang.StringBuilder.append();\n  \
             java.lang.StringBuilder.<init>();\n  \
             java.lang.StringBuilder.<init>(uVar1,0x10);\n  \
             java.lang.StringBuilder.append(0x6aa30cc9,1);\n  \
             (*DAT_70000000)(0x6aa30cc8);"
        );
    }

    #[test]
    fn globals_go_by_symbol_or_by_address() {
        let text = "  pcVar1 = pcRam000055ad068ff450;\n  \
                    uRam000055ad068ff458._4_4_ = 1;\n  \
                    return _iRam000055ad068ff460 + program0x1;";
        let named = name_globals(text, 16, |addr| {
            (addr == 0x55ad068ff450).then(|| "stackp".into())
        });
        assert_eq!(
            named,
            "  pcVar1 = stackp;\n  DAT_55ad068ff458._4_4_ = 1;\n  \
             return DAT_55ad068ff460 + program0x1;"
        );
    }

    #[test]
    fn remarks_about_the_decompilers_own_work_are_dropped() {
        let text = "\n/* WARNING: Removing unreachable block (ram,0x1000) */\n\
                    /* WARNING: Restarted to delay deadcode elimination for\n   space: stack */\n\
                    /* WARNING: Unknown calling convention */\n\nvoid f(void)\n\n{\n  return;\n}\n";
        assert_eq!(
            without_noise(text),
            "/* WARNING: Unknown calling convention */\n\nvoid f(void)\n\n{\n  return;\n}"
        );
    }
}
